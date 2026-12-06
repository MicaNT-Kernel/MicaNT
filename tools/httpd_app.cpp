/**
 * @file httpd_app.cpp
 * @brief Sovereign Dynamic Ring-3 Bare-Metal HTTP/1.1 Web Server (C:\Windows\System32\httpd.exe).
 *
 * ZERO direct `syscall` instructions! Dynamically imports ONLY standard Win32 & WinSock2 APIs
 * from KERNEL32.dll + WS2_32.dll -> NTDLL.dll -> Ring-0 Intel e1000 PCIe Bus-Master DMA & NTFS 3.1:
 *   - WSAStartup, socket, bind, listen, accept, recv, send, closesocket, WSACleanup, htons
 *   - CreateFileW, ReadFile, CloseHandle, QuerySystemProcessesMica, QueryNetAdapterInfoMica
 *
 * Live HTTP/1.1 Endpoints served directly from MicaNT bare-metal hardware:
 *   GET /                 -> Bare-Metal HTML Server Dashboard (live IP, MAC, PID, SMP cores, MSI-RX)
 *   GET /api/status       -> Live JSON Hardware, SMP, Process & Intel e1000 PCIe MSI 0x43 Telemetry
 *   GET /ntfs/<path>      -> Real on-disk NVMe NTFS 3.1 file stream via kernel32!CreateFileW + ReadFile
 *   GET /ext4/<path>      -> Real on-disk AHCI Ext4 E:\ file stream via Ring-0 ext4fs.sys + ReadFile
 *   GET /shutdown         -> Graceful RFC 793 shutdown returning JSON summary & ExitProcess(0)
 *
 * Usage:
 *   httpd.exe [port]      (default: 80)
 */

#include <cstdint>
#include <cstddef>
#include "../include/micant/shared/abi/ddk.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    while (n--) *d++ = static_cast<unsigned char>(c);
    return dst;
}

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct Win32FindDataW {
    uint32_t dwFileAttributes;
    uint64_t ftCreationTime;
    uint64_t ftLastAccessTime;
    uint64_t ftLastWriteTime;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t dwReserved0;
    uint32_t dwReserved1;
    wchar_t  cFileName[260];
    wchar_t  cAlternateFileName[14];
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* buf, uint32_t toRead, uint32_t* got, void* ov) noexcept;
__declspec(dllimport) int32_t     DeleteFileW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) void*       FindFirstFileW(const wchar_t* lpFileName, Win32FindDataW* lpFindFileData) noexcept;
__declspec(dllimport) int32_t     FindNextFileW(void* hFindFile, Win32FindDataW* lpFindFileData) noexcept;
__declspec(dllimport) int32_t     FindClose(void* hFindFile) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* h) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) int32_t     QuerySystemProcessesMica(void* outBuf, uint32_t bufLen) noexcept;
__declspec(dllimport) int32_t     QuerySystemModulesMica(void* outBuf, uint32_t bufLen) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* lpApplicationName, wchar_t* lpCommandLine,
                                                 void* lpProcessAttributes, void* lpThreadAttributes,
                                                 int32_t bInheritHandles, uint32_t dwCreationFlags,
                                                 void* lpEnvironment, const wchar_t* lpCurrentDirectory,
                                                 void* lpStartupInfo, ProcessInformation* lpProcessInformation) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;

__declspec(dllimport) int32_t  WSAStartup(uint16_t wVersionRequested, void* lpWSAData) noexcept;
__declspec(dllimport) int32_t  WSACleanup() noexcept;
__declspec(dllimport) uint64_t socket(int32_t af, int32_t type, int32_t protocol) noexcept;
__declspec(dllimport) int32_t  bind(uint64_t s, const void* addr, int32_t namelen) noexcept;
__declspec(dllimport) int32_t  listen(uint64_t s, int32_t backlog) noexcept;
__declspec(dllimport) uint64_t accept(uint64_t s, void* addr, int32_t* addrlen) noexcept;
__declspec(dllimport) int32_t  send(uint64_t s, const char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t  recv(uint64_t s, char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t  closesocket(uint64_t s) noexcept;
__declspec(dllimport) uint16_t htons(uint16_t v) noexcept;
__declspec(dllimport) uint16_t ntohs(uint16_t v) noexcept;
__declspec(dllimport) int32_t  QueryNetAdapterInfoMica(void* outBuf, uint32_t bufLen) noexcept;

} // extern "C"

namespace {

static constexpr uint32_t STD_OUTPUT_HANDLE = 0xFFFFFFF5u;
static constexpr uint64_t INVALID_SOCKET_VAL = ~0ULL;

#pragma pack(push, 1)
struct SockAddrIn {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};

struct NtProcRow {
    uint32_t pid;
    uint32_t parentPid;
    uint32_t state;
    uint32_t dllCount;
    uint64_t cr3Phys;
    uint64_t cpuTicks;
    uint64_t syscallCount;
    char     imageName[32];
};

struct NtSysProcSnap {
    uint32_t onlineCores;
    uint32_t procCount;
    uint64_t totalPreemptSwitches;
    uint64_t totalClockTicks;
    uint64_t mousePackets;
    uint64_t dwmComposites;
    uint32_t activeWindows;
    uint32_t reserved;
    NtProcRow rows[8];
};

struct NetAdapterInfo {
    uint32_t present;
    uint32_t linkUp;
    uint16_t vendorId;
    uint16_t deviceId;
    uint8_t  pciBus;
    uint8_t  pciDev;
    uint8_t  pciFunc;
    uint8_t  reserved0;
    uint8_t  mac[6];
    uint8_t  gatewayMac[6];
    uint32_t ipv4Addr;
    uint32_t subnetMask;
    uint32_t gatewayIp;
    uint32_t dnsIp;
    uint64_t txPackets;
    uint64_t rxPackets;
    uint64_t arpResolved;
    uint64_t icmpReplies;
    uint64_t tcpHandshakes;
    uint32_t dhcpBound;
    uint32_t dhcpServerIp;
    uint32_t dhcpLeaseSeconds;
    uint32_t dhcpRenewCount;
    uint64_t udpPackets;
    uint64_t dnsResolved;
    uint64_t msiIrqs;
    uint64_t rxIrqPackets;
    uint32_t msiVector;
    uint32_t msiEnabled;
};
#pragma pack(pop)

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

static bool StrEq(const char* a, const char* b) noexcept {
    size_t i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == '\0' && b[i] == '\0';
}

static bool StartsWith(const char* s, const char* pfx) noexcept {
    for (size_t i = 0; pfx[i]; ++i) {
        if (s[i] != pfx[i]) return false;
    }
    return true;
}

static void AppendStr(char* dst, size_t cap, const char* src) noexcept {
    size_t d = StrLen(dst);
    for (size_t i = 0; src[i] && d + 1 < cap; ++i) dst[d++] = src[i];
    dst[d] = '\0';
}

static void AppendU64(char* dst, size_t cap, uint64_t v) noexcept {
    char tmp[24];
    size_t n = 0;
    if (v == 0) tmp[n++] = '0';
    else {
        while (v > 0 && n < 22) {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    char rev[24];
    for (size_t i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    AppendStr(dst, cap, rev);
}

static void AppendHexByte(char* dst, size_t cap, uint8_t b) noexcept {
    const char hex[] = "0123456789ABCDEF";
    char s[3] = { hex[(b >> 4) & 0x0Fu], hex[b & 0x0Fu], '\0' };
    AppendStr(dst, cap, s);
}

static void AppendHex16(char* dst, size_t cap, uint16_t v) noexcept {
    AppendHexByte(dst, cap, static_cast<uint8_t>((v >> 8) & 0xFFu));
    AppendHexByte(dst, cap, static_cast<uint8_t>(v & 0xFFu));
}

static void AppendHex32(char* dst, size_t cap, uint32_t v) noexcept {
    AppendStr(dst, cap, "0x");
    for (int s = 24; s >= 0; s -= 8) {
        AppendHexByte(dst, cap, static_cast<uint8_t>((v >> s) & 0xFFu));
    }
}

static void AppendHex64(char* dst, size_t cap, uint64_t v) noexcept {
    AppendStr(dst, cap, "0x");
    for (int s = 56; s >= 0; s -= 8) {
        AppendHexByte(dst, cap, static_cast<uint8_t>((v >> s) & 0xFFu));
    }
}

static void AppendJsonEscaped(char* dst, size_t cap, const char* src) noexcept {
    size_t d = StrLen(dst);
    for (size_t i = 0; src && src[i] && d + 2 < cap; ++i) {
        unsigned char c = static_cast<unsigned char>(src[i]);
        if (c == '\\' || c == '"') {
            if (d + 3 >= cap) break;
            dst[d++] = '\\';
            dst[d++] = static_cast<char>(c);
        } else if (c >= 0x20u && c < 0x7Fu) {
            dst[d++] = static_cast<char>(c);
        }
    }
    dst[d] = '\0';
}

static void TrimPayloadToStr(const char* src, uint32_t len, char* dst, size_t cap) noexcept {
    uint32_t s = 0;
    while (s < len && (src[s] == ' ' || src[s] == '\t' || src[s] == '\r' || src[s] == '\n')) ++s;
    uint32_t e = len;
    while (e > s && (src[e - 1] == ' ' || src[e - 1] == '\t' || src[e - 1] == '\r' || src[e - 1] == '\n')) --e;
    size_t o = 0;
    for (uint32_t i = s; i < e && o + 1 < cap; ++i) dst[o++] = src[i];
    dst[o] = '\0';
}

static const char* ExtractBaseName(const char* path) noexcept {
    const char* base = path;
    for (const char* p = path; p && *p; ++p) {
        if (*p == '\\' || *p == '/') base = p + 1;
    }
    return base;
}

static const char* ProcStateName(uint32_t st) noexcept {
    switch (st) {
        case 1: return "Ready";
        case 2: return "Running";
        case 3: return "Waiting";
        case 4: return "Exited";
        default: return "System";
    }
}

static uint32_t PopCount32(uint32_t v) noexcept {
    uint32_t c = 0;
    while (v) { c += (v & 1u); v >>= 1; }
    return c;
}

static void AppendIpv4(char* dst, size_t cap, uint32_t ip) noexcept {
    AppendU64(dst, cap, ip & 0xFFu); AppendStr(dst, cap, ".");
    AppendU64(dst, cap, (ip >> 8) & 0xFFu); AppendStr(dst, cap, ".");
    AppendU64(dst, cap, (ip >> 16) & 0xFFu); AppendStr(dst, cap, ".");
    AppendU64(dst, cap, (ip >> 24) & 0xFFu);
}

static void AppendMac(char* dst, size_t cap, const uint8_t mac[6]) noexcept {
    for (int i = 0; i < 6; ++i) {
        if (i > 0) AppendStr(dst, cap, ":");
        AppendHexByte(dst, cap, mac[i]);
    }
}

static void PrintLine(void* hOut, const char* s) noexcept {
    char buf[196];
    size_t n = 0;
    while (s[n] && n + 3 < sizeof(buf)) { buf[n] = s[n]; ++n; }
    buf[n++] = '\r';
    buf[n++] = '\n';
    uint32_t wr = 0;
    WriteFile(hOut, buf, static_cast<uint32_t>(n), &wr, nullptr);
}

static int Tokenize(const char* cmd, char argvBuf[6][64]) noexcept {
    int argc = 0;
    size_t i = 0;
    while (cmd[i] && argc < 6) {
        while (cmd[i] == ' ' || cmd[i] == '\t') ++i;
        if (!cmd[i]) break;
        size_t o = 0;
        while (cmd[i] && cmd[i] != ' ' && cmd[i] != '\t' && o + 1 < 64) argvBuf[argc][o++] = cmd[i++];
        argvBuf[argc][o] = '\0';
        argc++;
    }
    return argc;
}

static uint16_t ParsePort(const char* s, uint16_t fallback) noexcept {
    uint32_t p = 0;
    for (size_t k = 0; s[k] >= '0' && s[k] <= '9'; ++k) {
        p = p * 10u + static_cast<uint32_t>(s[k] - '0');
    }
    return (p > 0 && p <= 65535u) ? static_cast<uint16_t>(p) : fallback;
}

static bool ParseHttpRequestLine(const char* req, int32_t reqLen, char* methodOut, size_t mCap, char* pathOut, size_t pCap) noexcept {
    int32_t i = 0;
    size_t mo = 0;
    while (i < reqLen && req[i] != ' ' && req[i] != '\r' && req[i] != '\n') {
        if (mo + 1 < mCap) methodOut[mo++] = req[i];
        ++i;
    }
    methodOut[mo] = '\0';
    if (i >= reqLen || req[i] != ' ') return false;
    while (i < reqLen && req[i] == ' ') ++i;
    size_t po = 0;
    while (i < reqLen && req[i] != ' ' && req[i] != '?' && req[i] != '\r' && req[i] != '\n') {
        if (po + 1 < pCap) pathOut[po++] = req[i];
        ++i;
    }
    pathOut[po] = '\0';
    return (mo > 0 && po > 0);
}

static bool EndsWith(const char* s, const char* sfx) noexcept {
    size_t sl = StrLen(s);
    size_t xl = StrLen(sfx);
    if (xl > sl) return false;
    for (size_t i = 0; i < xl; ++i) {
        if (s[sl - xl + i] != sfx[i]) return false;
    }
    return true;
}

static int32_t SendAll(uint64_t clientSock, const char* data, size_t len) noexcept {
    size_t off = 0;
    while (off < len) {
        size_t chunk = (len - off > 4096u) ? 4096u : (len - off);
        int32_t sent = send(clientSock, data + off, static_cast<int32_t>(chunk), 0);
        if (sent <= 0) return -1;
        off += static_cast<size_t>(sent);
    }
    return static_cast<int32_t>(off);
}

static int32_t SendHttpResponse(
    uint64_t clientSock,
    const char* statusLine,
    const char* contentType,
    const char* body,
    size_t bodyLen
) noexcept {
    char hdrBuf[512];
    hdrBuf[0] = '\0';
    AppendStr(hdrBuf, sizeof(hdrBuf), "HTTP/1.1 ");
    AppendStr(hdrBuf, sizeof(hdrBuf), statusLine);
    AppendStr(hdrBuf, sizeof(hdrBuf), "\r\nServer: MicaNT-HTTPD/10.0 (Bare-Metal x86_64 e1000 MSI-0x43)\r\nContent-Type: ");
    AppendStr(hdrBuf, sizeof(hdrBuf), contentType);
    AppendStr(hdrBuf, sizeof(hdrBuf), "\r\nContent-Length: ");
    AppendU64(hdrBuf, sizeof(hdrBuf), bodyLen);
    AppendStr(hdrBuf, sizeof(hdrBuf), "\r\nConnection: close\r\n\r\n");

    size_t hdrLen = StrLen(hdrBuf);
    if (SendAll(clientSock, hdrBuf, hdrLen) < 0) return -1;
    if (bodyLen > 0) {
        if (SendAll(clientSock, body, bodyLen) < 0) return -1;
    }
    return static_cast<int32_t>(hdrLen + bodyLen);
}

static bool BuildVfsWidePath(const char* volPrefix, const char* urlSubPath, wchar_t* wPath, size_t cap) noexcept {
    if (!urlSubPath || !urlSubPath[0] || !wPath || cap < 8) return false;

    // Reject path traversal
    for (size_t i = 0; urlSubPath[i]; ++i) {
        if (urlSubPath[i] == '.' && urlSubPath[i + 1] == '.') return false;
    }

    size_t o = 0;
    if (volPrefix && volPrefix[0]) {
        for (size_t i = 0; volPrefix[i] && o + 1 < cap; ++i) {
            wPath[o++] = static_cast<wchar_t>(static_cast<unsigned char>(volPrefix[i]));
        }
    }
    size_t startIdx = 0;
    while (urlSubPath[startIdx] == '/' || urlSubPath[startIdx] == '\\') ++startIdx;
    if (!urlSubPath[startIdx]) return false;
    if (o == 0 || wPath[o - 1] != L'\\') {
        if (o + 1 >= cap) return false;
        wPath[o++] = L'\\';
    }
    for (size_t i = startIdx; urlSubPath[i] && o + 1 < cap; ++i) {
        char c = urlSubPath[i];
        wPath[o++] = (c == '/') ? L'\\' : static_cast<wchar_t>(static_cast<unsigned char>(c));
    }
    wPath[o] = L'\0';
    return true;
}

static bool ReadVfsFile(const char* volPrefix, const char* urlSubPath, char* outBuf, uint32_t maxBytes, uint32_t& outRead) noexcept {
    outRead = 0;
    wchar_t wPath[192];
    if (!BuildVfsWidePath(volPrefix, urlSubPath, wPath, 192)) return false;

    void* hFile = CreateFileW(wPath, 0x80000000u /* GENERIC_READ */, 1u, nullptr, 3u /* OPEN_EXISTING */, 0x80u, nullptr);
    if (hFile == reinterpret_cast<void*>(-1) || hFile == nullptr) {
        return false;
    }
    uint32_t total = 0;
    while (total < maxBytes) {
        uint32_t got = 0;
        uint32_t want = maxBytes - total;
        if (want > 16384u) want = 16384u;
        int32_t ok = ReadFile(hFile, outBuf + total, want, &got, nullptr);
        if (!ok) {
            CloseHandle(hFile);
            return false;
        }
        if (got == 0) break;
        total += got;
    }
    CloseHandle(hFile);
    outRead = total;
    return true;
}

static bool WriteVfsFile(const char* volPrefix, const char* urlSubPath, const char* data, uint32_t dataLen) noexcept {
    wchar_t wPath[192];
    if (!BuildVfsWidePath(volPrefix, urlSubPath, wPath, 192)) return false;

    void* hFile = CreateFileW(wPath, 0x40000000u /* GENERIC_WRITE */, 0u, nullptr, 2u /* CREATE_ALWAYS */, 0x80u, nullptr);
    if (hFile == reinterpret_cast<void*>(-1) || hFile == nullptr) {
        return false;
    }
    uint32_t total = 0;
    while (total < dataLen) {
        uint32_t chunk = dataLen - total;
        if (chunk > 16384u) chunk = 16384u;
        uint32_t wr = 0;
        if (!WriteFile(hFile, data + total, chunk, &wr, nullptr) || wr != chunk) {
            CloseHandle(hFile);
            return false;
        }
        total += wr;
    }
    CloseHandle(hFile);
    return true;
}

static bool DeleteVfsFile(const char* volPrefix, const char* urlSubPath) noexcept {
    wchar_t wPath[192];
    if (!BuildVfsWidePath(volPrefix, urlSubPath, wPath, 192)) return false;
    return DeleteFileW(wPath) != 0;
}

static bool ListVfsDirJson(const char* fsName, const char* volPrefix, const char* urlSubPath, char* outBuf, size_t cap) noexcept {
    // Reject path traversal
    if (urlSubPath) {
        for (size_t i = 0; urlSubPath[i]; ++i) {
            if (urlSubPath[i] == '.' && urlSubPath[i + 1] == '.') return false;
        }
    }
    wchar_t wPat[192];
    size_t o = 0;
    if (volPrefix && volPrefix[0]) {
        for (size_t i = 0; volPrefix[i] && o + 4 < 192; ++i) {
            wPat[o++] = static_cast<wchar_t>(static_cast<unsigned char>(volPrefix[i]));
        }
    }
    if (o == 0 || wPat[o - 1] != L'\\') wPat[o++] = L'\\';
    if (urlSubPath && urlSubPath[0]) {
        size_t s = 0;
        while (urlSubPath[s] == '/' || urlSubPath[s] == '\\') ++s;
        for (size_t i = s; urlSubPath[i] && o + 4 < 192; ++i) {
            char c = urlSubPath[i];
            wPat[o++] = (c == '/') ? L'\\' : static_cast<wchar_t>(static_cast<unsigned char>(c));
        }
        if (o > 0 && wPat[o - 1] != L'\\') wPat[o++] = L'\\';
    }
    wPat[o++] = L'*';
    wPat[o] = L'\0';

    Win32FindDataW fd{};
    void* hFind = FindFirstFileW(wPat, &fd);
    if (hFind == reinterpret_cast<void*>(-1) || hFind == nullptr) return false;

    outBuf[0] = '\0';
    AppendStr(outBuf, cap, "{\"fs\":\"");
    AppendStr(outBuf, cap, fsName);
    AppendStr(outBuf, cap, "\",\"entries\":[");
    uint32_t count = 0;
    do {
        if (count > 0) AppendStr(outBuf, cap, ",");
        AppendStr(outBuf, cap, "{\"name\":\"");
        char nm[128];
        size_t no = 0;
        for (size_t i = 0; fd.cFileName[i] && no + 1 < sizeof(nm); ++i) {
            char c = static_cast<char>(fd.cFileName[i] & 0x7Fu);
            if (c == '"' || c == '\\') c = '_';
            nm[no++] = c;
        }
        nm[no] = '\0';
        AppendStr(outBuf, cap, nm);
        AppendStr(outBuf, cap, "\",\"size\":");
        uint64_t sz = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | static_cast<uint64_t>(fd.nFileSizeLow);
        AppendU64(outBuf, cap, sz);
        AppendStr(outBuf, cap, ",\"dir\":");
        AppendStr(outBuf, cap, (fd.dwFileAttributes & 0x10u) ? "true}" : "false}");
        count++;
        if (count >= 64u) break;
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    AppendStr(outBuf, cap, "],\"count\":");
    AppendU64(outBuf, cap, count);
    AppendStr(outBuf, cap, "}\r\n");
    return true;
}

static int32_t FindHeaderEnd(const char* buf, int32_t len) noexcept {
    for (int32_t i = 0; i + 3 < len; ++i) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return i + 4;
        }
    }
    return -1;
}

static char ToLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static int64_t ParseContentLength(const char* hdr, int32_t hdrLen) noexcept {
    const char key[] = "content-length:";
    constexpr int32_t kLen = 15;
    for (int32_t i = 0; i + kLen < hdrLen; ++i) {
        if (i == 0 || hdr[i - 1] == '\n') {
            bool match = true;
            for (int32_t j = 0; j < kLen; ++j) {
                if (ToLowerAscii(hdr[i + j]) != key[j]) { match = false; break; }
            }
            if (match) {
                int32_t p = i + kLen;
                while (p < hdrLen && (hdr[p] == ' ' || hdr[p] == '\t')) ++p;
                int64_t val = 0;
                bool any = false;
                while (p < hdrLen && hdr[p] >= '0' && hdr[p] <= '9') {
                    any = true;
                    val = val * 10 + (hdr[p] - '0');
                    if (val > 1048576) return val;
                    ++p;
                }
                return any ? val : -1;
            }
        }
    }
    return 0;
}

static NtSysProcSnap  g_snap;
static micant::abi::MicaSystemModuleSnapshot g_mods;
static NetAdapterInfo g_nic;
static char           g_reqBuf[4096];
static char           g_uploadBuf[65536];
static char           g_bodyBuf[32768];

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    char argv[6][64]{};
    int argc = Tokenize(GetCommandLineA(), argv);
    uint16_t port = (argc >= 2) ? ParsePort(argv[1], 80u) : 80u;

    uint8_t wsaBuf[512]{};
    if (WSAStartup(0x0202u, wsaBuf) != 0) {
        PrintLine(hOut, "[httpd] ERROR: WSAStartup failed.");
        ExitProcess(1);
    }

    QueryNetAdapterInfoMica(&g_nic, sizeof(g_nic));
    QuerySystemProcessesMica(&g_snap, sizeof(g_snap));

    uint64_t listenSock = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
    if (listenSock == INVALID_SOCKET_VAL) {
        PrintLine(hOut, "[httpd] ERROR: ws2_32!socket failed.");
        WSACleanup();
        ExitProcess(1);
    }

    SockAddrIn bindAddr{};
    bindAddr.sin_family = 2; // AF_INET
    bindAddr.sin_port = htons(port);
    bindAddr.sin_addr = 0;   // INADDR_ANY (0.0.0.0)

    if (bind(listenSock, &bindAddr, sizeof(bindAddr)) != 0) {
        PrintLine(hOut, "[httpd] ERROR: ws2_32!bind failed.");
        closesocket(listenSock);
        WSACleanup();
        ExitProcess(1);
    }

    if (listen(listenSock, 8) != 0) {
        PrintLine(hOut, "[httpd] ERROR: ws2_32!listen failed.");
        closesocket(listenSock);
        WSACleanup();
        ExitProcess(1);
    }

    PrintLine(hOut, "==========================================================================");
    PrintLine(hOut, "  MicaNT Bare-Metal HTTP/1.1 Server (Ring-3 httpd.exe | 0 Direct Syscalls)");
    PrintLine(hOut, "==========================================================================");

    char bLine[140]{};
    AppendStr(bLine, sizeof(bLine), "[httpd] LISTENING on ");
    AppendIpv4(bLine, sizeof(bLine), g_nic.ipv4Addr);
    AppendStr(bLine, sizeof(bLine), ":");
    AppendU64(bLine, sizeof(bLine), port);
    AppendStr(bLine, sizeof(bLine), " | MAC=");
    AppendMac(bLine, sizeof(bLine), g_nic.mac);
    AppendStr(bLine, sizeof(bLine), " | PID=");
    AppendU64(bLine, sizeof(bLine), GetCurrentProcessId());
    PrintLine(hOut, bLine);
    PrintLine(hOut, "[httpd] Routes: GET/POST/DELETE /ntfs|/ext4 | /api/status /api/procs /api/drivers[/load|/unload|/crypto] /api/exec /shutdown");

    uint32_t servedCount = 0;
    bool running = true;

    while (running) {
        SockAddrIn peer{};
        int32_t peerLen = sizeof(peer);
        uint64_t clientSock = accept(listenSock, &peer, &peerLen);
        if (clientSock == INVALID_SOCKET_VAL) break;

        memset(g_reqBuf, 0, sizeof(g_reqBuf));
        int32_t rlen = 0;
        int32_t hdrEnd = -1;
        while (rlen < static_cast<int32_t>(sizeof(g_reqBuf) - 1)) {
            int32_t got = recv(clientSock, g_reqBuf + rlen, static_cast<int32_t>(sizeof(g_reqBuf) - 1 - rlen), 0);
            if (got <= 0) break;
            rlen += got;
            hdrEnd = FindHeaderEnd(g_reqBuf, rlen);
            if (hdrEnd > 0) break;
        }
        if (rlen <= 0) {
            closesocket(clientSock);
            continue;
        }
        g_reqBuf[rlen] = '\0';

        char method[16]{};
        char path[128]{};
        if (!ParseHttpRequestLine(g_reqBuf, rlen, method, sizeof(method), path, sizeof(path))) {
            const char bad[] = "400 Bad Request\r\n";
            SendHttpResponse(clientSock, "400 Bad Request", "text/plain", bad, sizeof(bad) - 1);
            closesocket(clientSock);
            continue;
        }

        // For POST/PUT requests, collect the full Content-Length payload into g_uploadBuf
        uint32_t uploadLen = 0;
        bool payloadTooLarge = false;
        bool isPost = StrEq(method, "POST") || StrEq(method, "PUT");
        if (isPost && hdrEnd > 0) {
            int64_t clen = ParseContentLength(g_reqBuf, hdrEnd);
            if (clen < 0 || clen > static_cast<int64_t>(sizeof(g_uploadBuf))) {
                payloadTooLarge = true;
            } else {
                uint32_t want = static_cast<uint32_t>(clen);
                int32_t already = rlen - hdrEnd;
                if (already > 0) {
                    uint32_t copyN = (static_cast<uint32_t>(already) <= want) ? static_cast<uint32_t>(already) : want;
                    for (uint32_t k = 0; k < copyN; ++k) g_uploadBuf[k] = g_reqBuf[hdrEnd + static_cast<int32_t>(k)];
                    uploadLen = copyN;
                }
                while (uploadLen < want) {
                    uint32_t rem = want - uploadLen;
                    int32_t got = recv(clientSock, g_uploadBuf + uploadLen, static_cast<int32_t>(rem), 0);
                    if (got <= 0) break;
                    uploadLen += static_cast<uint32_t>(got);
                }
            }
        }

        servedCount++;
        QueryNetAdapterInfoMica(&g_nic, sizeof(g_nic));
        QuerySystemProcessesMica(&g_snap, sizeof(g_snap));

        const char* statusStr = "200 OK";
        const char* ctype = "text/plain";
        size_t bodyLen = 0;

        if (payloadTooLarge) {
            statusStr = "413 Payload Too Large";
            ctype = "text/plain";
            g_bodyBuf[0] = '\0';
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "413 Payload Too Large (max 65536 B)\r\n");
            bodyLen = StrLen(g_bodyBuf);
        } else if (isPost && ((StartsWith(path, "/ntfs/") && path[6] != '\0') || (StartsWith(path, "/ext4/") && path[6] != '\0'))) {
            bool isExt4 = StartsWith(path, "/ext4/");
            const char* volPfx = isExt4 ? "E:" : "";
            const char* fsName = isExt4 ? "ext4" : "ntfs";
            if (WriteVfsFile(volPfx, path + 6, g_uploadBuf, uploadLen)) {
                statusStr = "201 Created";
                ctype = "application/json";
                g_bodyBuf[0] = '\0';
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"created\":true,\"fs\":\"");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), fsName);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"path\":\"");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), path + 6);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"bytes\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), uploadLen);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "}\r\n");
                bodyLen = StrLen(g_bodyBuf);
            } else {
                statusStr = "500 Internal Server Error";
                ctype = "text/plain";
                g_bodyBuf[0] = '\0';
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "500 VFS Write Failed: ");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), path);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\r\n");
                bodyLen = StrLen(g_bodyBuf);
            }
        } else if (StrEq(method, "DELETE") && ((StartsWith(path, "/ntfs/") && path[6] != '\0') || (StartsWith(path, "/ext4/") && path[6] != '\0'))) {
            bool isExt4 = StartsWith(path, "/ext4/");
            const char* volPfx = isExt4 ? "E:" : "";
            const char* fsName = isExt4 ? "ext4" : "ntfs";
            if (DeleteVfsFile(volPfx, path + 6)) {
                statusStr = "200 OK";
                ctype = "application/json";
                g_bodyBuf[0] = '\0';
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"deleted\":true,\"fs\":\"");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), fsName);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"path\":\"");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), path + 6);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\"}\r\n");
                bodyLen = StrLen(g_bodyBuf);
            } else {
                statusStr = "404 Not Found";
                ctype = "text/plain";
                g_bodyBuf[0] = '\0';
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "404 Delete Target Not Found: ");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), path);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\r\n");
                bodyLen = StrLen(g_bodyBuf);
            }
        } else if (StrEq(path, "/ntfs") || StrEq(path, "/ntfs/") || StrEq(path, "/ext4") || StrEq(path, "/ext4/")) {
            bool isExt4 = StartsWith(path, "/ext4");
            if (ListVfsDirJson(isExt4 ? "ext4" : "ntfs", isExt4 ? "E:" : "C:", "", g_bodyBuf, sizeof(g_bodyBuf))) {
                ctype = "application/json";
                bodyLen = StrLen(g_bodyBuf);
            } else {
                statusStr = "404 Not Found";
                ctype = "text/plain";
                g_bodyBuf[0] = '\0';
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "404 Directory Not Found\r\n");
                bodyLen = StrLen(g_bodyBuf);
            }
        } else if (StrEq(path, "/") || StrEq(path, "/index.html")) {
            ctype = "text/html; charset=utf-8";
            g_bodyBuf[0] = '\0';
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf),
                "<!doctype html><html><head><title>MicaNT Bare-Metal HTTP/1.1 Server</title></head>"
                "<body><h1>MicaNT Sovereign Bare-Metal OS (x86_64 UEFI)</h1>"
                "<p>Served live from Ring-3 <b>C:\\Windows\\System32\\httpd.exe</b> over Intel e1000 PCIe DMA!</p>"
                "<ul><li>IPv4: ");
            AppendIpv4(g_bodyBuf, sizeof(g_bodyBuf), g_nic.ipv4Addr);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "</li><li>MAC: ");
            AppendMac(g_bodyBuf, sizeof(g_bodyBuf), g_nic.mac);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "</li><li>SMP Cores: ");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_snap.onlineCores ? g_snap.onlineCores : 4);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "</li><li>PID: ");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), GetCurrentProcessId());
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "</li><li>Requests Served: ");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), servedCount);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf),
                "</li></ul><p>Endpoints: <a href=\"/api/status\">/api/status</a> | "
                "<a href=\"/ntfs/MicaNT/system.ini\">/ntfs/MicaNT/system.ini</a> | "
                "<a href=\"/ext4/payload_12k.bin\">/ext4/payload_12k.bin</a></p></body></html>\r\n");
            bodyLen = StrLen(g_bodyBuf);
        } else if (isPost && StrEq(path, "/api/drivers/load")) {
            char drvPath[128]{};
            TrimPayloadToStr(g_uploadBuf, uploadLen, drvPath, sizeof(drvPath));
            const char* base = ExtractBaseName(drvPath);
            ctype = "application/json";
            g_bodyBuf[0] = '\0';
            if (drvPath[0] != '\0' && LoadDriverMica(drvPath, base)) {
                statusStr = "200 OK";
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"loaded\":true,\"name\":\"");
                AppendJsonEscaped(g_bodyBuf, sizeof(g_bodyBuf), base);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"path\":\"");
                AppendJsonEscaped(g_bodyBuf, sizeof(g_bodyBuf), drvPath);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\"}\r\n");
            } else {
                statusStr = "500 Internal Server Error";
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"loaded\":false,\"path\":\"");
                AppendJsonEscaped(g_bodyBuf, sizeof(g_bodyBuf), drvPath);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\"}\r\n");
            }
            bodyLen = StrLen(g_bodyBuf);
        } else if (isPost && StrEq(path, "/api/drivers/unload")) {
            char drvName[64]{};
            TrimPayloadToStr(g_uploadBuf, uploadLen, drvName, sizeof(drvName));
            ctype = "application/json";
            g_bodyBuf[0] = '\0';
            if (drvName[0] != '\0' && UnloadDriverMica(drvName)) {
                statusStr = "200 OK";
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"unloaded\":true,\"name\":\"");
                AppendJsonEscaped(g_bodyBuf, sizeof(g_bodyBuf), drvName);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\"}\r\n");
            } else {
                statusStr = "404 Not Found";
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"unloaded\":false,\"name\":\"");
                AppendJsonEscaped(g_bodyBuf, sizeof(g_bodyBuf), drvName);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\"}\r\n");
            }
            bodyLen = StrLen(g_bodyBuf);
        } else if (isPost && StrEq(path, "/api/drivers/crypto")) {
            uint32_t inLen = (uploadLen <= 512u) ? uploadLen : 512u;
            micant::abi::MicaCryptoHashReply rep{};
            micant::abi::MicaDeviceIoControlReq req{};
            const char devNm[] = "\\Device\\MicaCrypto";
            for (size_t k = 0; devNm[k] && k + 1 < sizeof(req.deviceName); ++k) req.deviceName[k] = devNm[k];
            req.ioControlCode = micant::abi::MICA_IOCTL_CRYPTO_HASH;
            req.inputLength   = inLen;
            req.inputPtr      = reinterpret_cast<uint64_t>(g_uploadBuf);
            req.outputLength  = sizeof(rep);
            req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
            ctype = "application/json";
            g_bodyBuf[0] = '\0';
            if (DeviceIoControlMica(&req)) {
                statusStr = "200 OK";
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"device\":\"\\\\Device\\\\MicaCrypto\",\"crc32\":\"");
                AppendHex32(g_bodyBuf, sizeof(g_bodyBuf), rep.crc32);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"fnv64\":\"");
                AppendHex64(g_bodyBuf, sizeof(g_bodyBuf), rep.fnv64);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"len\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), rep.inputLen);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "}\r\n");
            } else {
                statusStr = "503 Service Unavailable";
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"error\":\"driver_unavailable\",\"device\":\"\\\\Device\\\\MicaCrypto\"}\r\n");
            }
            bodyLen = StrLen(g_bodyBuf);
        } else if (isPost && StrEq(path, "/api/exec")) {
            char cmdLine[224]{};
            TrimPayloadToStr(g_uploadBuf, uploadLen, cmdLine, sizeof(cmdLine));
            char exeTok[128]{};
            size_t ti = 0;
            while (cmdLine[ti] && cmdLine[ti] != ' ' && cmdLine[ti] != '\t' && ti + 1 < sizeof(exeTok)) {
                exeTok[ti] = cmdLine[ti];
                ++ti;
            }
            exeTok[ti] = '\0';
            char resolvedExe[160]{};
            bool hasSlashOrColon = false;
            for (size_t k = 0; exeTok[k]; ++k) {
                if (exeTok[k] == '\\' || exeTok[k] == '/' || exeTok[k] == ':') { hasSlashOrColon = true; break; }
            }
            if (!hasSlashOrColon && exeTok[0] != '\0') {
                AppendStr(resolvedExe, sizeof(resolvedExe), "\\Windows\\System32\\");
            }
            AppendStr(resolvedExe, sizeof(resolvedExe), exeTok);
            wchar_t wExe[160]{};
            wchar_t wCmd[240]{};
            for (size_t k = 0; resolvedExe[k] && k + 1 < 160; ++k) wExe[k] = static_cast<wchar_t>(resolvedExe[k]);
            for (size_t k = 0; cmdLine[k] && k + 1 < 240; ++k) wCmd[k] = static_cast<wchar_t>(cmdLine[k]);

            ProcessInformation pi{};
            ctype = "application/json";
            g_bodyBuf[0] = '\0';
            if (resolvedExe[0] != '\0' &&
                CreateProcessW(wExe, wCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
                uint32_t waitRes = WaitForSingleObject(pi.hProcess, 0xFFFFFFFFu);
                uint32_t exitCode = 0xBADu;
                GetExitCodeProcess(pi.hProcess, &exitCode);
                statusStr = "200 OK";
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"executed\":true,\"pid\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), pi.dwProcessId);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"wait\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), waitRes);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"exit_code\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), exitCode);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"path\":\"");
                AppendJsonEscaped(g_bodyBuf, sizeof(g_bodyBuf), resolvedExe);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\"}\r\n");
            } else {
                statusStr = "500 Internal Server Error";
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"executed\":false,\"path\":\"");
                AppendJsonEscaped(g_bodyBuf, sizeof(g_bodyBuf), resolvedExe);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\"}\r\n");
            }
            bodyLen = StrLen(g_bodyBuf);
        } else if (StrEq(path, "/api/procs")) {
            ctype = "application/json";
            g_bodyBuf[0] = '\0';
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"milestone\":31,\"cores\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_snap.onlineCores ? g_snap.onlineCores : 4);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"proc_count\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_snap.procCount);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"preempts\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_snap.totalPreemptSwitches);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"ticks\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_snap.totalClockTicks);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"procs\":[");
            uint32_t lim = (g_snap.procCount <= 8u) ? g_snap.procCount : 8u;
            uint32_t emitted = 0;
            for (uint32_t k = 0; k < lim; ++k) {
                const auto& r = g_snap.rows[k];
                if (r.pid == 0) continue;
                if (emitted++ > 0) AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"pid\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), r.pid);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"ppid\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), r.parentPid);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"state\":\"");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ProcStateName(r.state));
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"dlls\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), r.dllCount);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"cr3\":\"");
                AppendHex64(g_bodyBuf, sizeof(g_bodyBuf), r.cr3Phys);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"ticks\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), r.cpuTicks);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"syscalls\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), r.syscallCount);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"name\":\"");
                AppendJsonEscaped(g_bodyBuf, sizeof(g_bodyBuf), r.imageName[0] ? r.imageName : "proc.exe");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\"}");
            }
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "]}\r\n");
            bodyLen = StrLen(g_bodyBuf);
        } else if (StrEq(path, "/api/drivers")) {
            ctype = "application/json";
            memset(&g_mods, 0, sizeof(g_mods));
            QuerySystemModulesMica(&g_mods, sizeof(g_mods));
            g_bodyBuf[0] = '\0';
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"milestone\":31,\"count\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_mods.moduleCount);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"smep_cores\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), PopCount32(g_mods.smepCoresMask));
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"smap_cores\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), PopCount32(g_mods.smapCoresMask));
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"wx_pages\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_mods.wxProtectedPages);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"total_irps\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_mods.totalDriverIrps);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"nvme_msi\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_mods.nvmeMsiIrqs);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"nic_msi\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_mods.nicMsiIrqs);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"drivers\":[");
            uint32_t lim = (g_mods.moduleCount <= 16u) ? g_mods.moduleCount : 16u;
            for (uint32_t d = 0; d < lim; ++d) {
                if (d > 0) AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",");
                const auto& m = g_mods.modules[d];
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"name\":\"");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), m.name);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"base\":\"");
                AppendHex64(g_bodyBuf, sizeof(g_bodyBuf), m.baseVa);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"size\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), m.imageSize);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"iat\":");
                AppendU64(g_bodyBuf, sizeof(g_bodyBuf), m.importsBound);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "}");
            }
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "]}\r\n");
            bodyLen = StrLen(g_bodyBuf);
        } else if (StrEq(path, "/api/status")) {
            ctype = "application/json";
            g_bodyBuf[0] = '\0';
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"server\":\"MicaNT-HTTPD/10.0\",\"milestone\":31,\"arch\":\"x86_64-uefi\",\"cores\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_snap.onlineCores ? g_snap.onlineCores : 4);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"procs\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_snap.procCount);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"pid\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), GetCurrentProcessId());
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"ip\":\"");
            AppendIpv4(g_bodyBuf, sizeof(g_bodyBuf), g_nic.ipv4Addr);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"mac\":\"");
            AppendMac(g_bodyBuf, sizeof(g_bodyBuf), g_nic.mac);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"nic\":\"");
            AppendHex16(g_bodyBuf, sizeof(g_bodyBuf), g_nic.vendorId);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ":");
            AppendHex16(g_bodyBuf, sizeof(g_bodyBuf), g_nic.deviceId);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\",\"dhcp_bound\":");
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), g_nic.dhcpBound ? "true" : "false");
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"dhcp_lease_s\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.dhcpLeaseSeconds);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"tx_pkts\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.txPackets);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"rx_pkts\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.rxPackets);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"udp_pkts\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.udpPackets);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"dns_resolved\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.dnsResolved);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"tcp_handshakes\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.tcpHandshakes);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"msi_enabled\":");
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), g_nic.msiEnabled ? "true" : "false");
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"msi_vector\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.msiVector);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"msi_irqs\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.msiIrqs);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"irq_rx_pkts\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), g_nic.rxIrqPackets);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), ",\"requests_served\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), servedCount);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "}\r\n");
            bodyLen = StrLen(g_bodyBuf);
        } else if (StartsWith(path, "/ntfs/") && path[6] != '\0') {
            uint32_t fileBytes = 0;
            if (ReadVfsFile("", path + 6, g_bodyBuf, static_cast<uint32_t>(sizeof(g_bodyBuf)), fileBytes)) {
                ctype = EndsWith(path, ".bin") ? "application/octet-stream" : "text/plain; charset=utf-8";
                bodyLen = fileBytes;
            } else {
                statusStr = "404 Not Found";
                ctype = "text/plain";
                g_bodyBuf[0] = '\0';
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "404 NTFS File Not Found: ");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), path + 5);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\r\n");
                bodyLen = StrLen(g_bodyBuf);
            }
        } else if (StartsWith(path, "/ext4/") && path[6] != '\0') {
            uint32_t fileBytes = 0;
            if (ReadVfsFile("E:", path + 6, g_bodyBuf, static_cast<uint32_t>(sizeof(g_bodyBuf)), fileBytes)) {
                ctype = EndsWith(path, ".bin") ? "application/octet-stream" : "text/plain; charset=utf-8";
                bodyLen = fileBytes;
            } else {
                statusStr = "404 Not Found";
                ctype = "text/plain";
                g_bodyBuf[0] = '\0';
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "404 Ext4 File Not Found: ");
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), path + 5);
                AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\r\n");
                bodyLen = StrLen(g_bodyBuf);
            }
        } else if (StrEq(path, "/shutdown")) {
            ctype = "application/json";
            g_bodyBuf[0] = '\0';
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "{\"shutdown\":true,\"server\":\"MicaNT-HTTPD/10.0\",\"served\":");
            AppendU64(g_bodyBuf, sizeof(g_bodyBuf), servedCount);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "}\r\n");
            bodyLen = StrLen(g_bodyBuf);
            running = false;
        } else {
            statusStr = "404 Not Found";
            ctype = "text/plain";
            g_bodyBuf[0] = '\0';
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "404 Not Found: ");
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), path);
            AppendStr(g_bodyBuf, sizeof(g_bodyBuf), "\r\n");
            bodyLen = StrLen(g_bodyBuf);
        }

        SendHttpResponse(clientSock, statusStr, ctype, g_bodyBuf, bodyLen);
        closesocket(clientSock);

        char logLine[140]{};
        AppendStr(logLine, sizeof(logLine), "[HTTP #");
        AppendU64(logLine, sizeof(logLine), servedCount);
        AppendStr(logLine, sizeof(logLine), "] ");
        AppendIpv4(logLine, sizeof(logLine), peer.sin_addr);
        AppendStr(logLine, sizeof(logLine), ":");
        AppendU64(logLine, sizeof(logLine), ntohs(peer.sin_port));
        AppendStr(logLine, sizeof(logLine), " ");
        AppendStr(logLine, sizeof(logLine), method);
        AppendStr(logLine, sizeof(logLine), " ");
        AppendStr(logLine, sizeof(logLine), path);
        AppendStr(logLine, sizeof(logLine), " -> ");
        AppendStr(logLine, sizeof(logLine), statusStr);
        AppendStr(logLine, sizeof(logLine), " (");
        AppendU64(logLine, sizeof(logLine), bodyLen);
        AppendStr(logLine, sizeof(logLine), " B)");
        PrintLine(hOut, logLine);
    }

    closesocket(listenSock);
    WSACleanup();

    char bye[128]{};
    AppendStr(bye, sizeof(bye), "[httpd] Graceful RFC 793 shutdown complete! Total HTTP/1.1 requests served: ");
    AppendU64(bye, sizeof(bye), servedCount);
    PrintLine(hOut, bye);
    ExitProcess(0);
}
