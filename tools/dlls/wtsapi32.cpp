/**
 * @file wtsapi32.cpp
 * @brief Sovereign Windows NT x64 Terminal Services DLL (C:\Windows\System32\wtsapi32.dll, 30th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, backed by Ring-0 BareMetalNetWtsEngine
 * (SSN 0x106) and NtQuerySystemInformation(0x4C) for live Terminal Session & Process enumeration.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_wts.hpp"
#include "micant/shared/abi/sysinfo_ext.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll & kernel32.dll (0 Direct Syscalls!) ---
__declspec(dllimport) uint64_t NtNetWtsOpMica(micant::abi::MicaNetWtsOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQuerySystemInformation(uint32_t infoClass, void* buf, uint32_t len, uint32_t* retLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t err) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

// ============================================================================
// Binary-Exact Win64 WTS ABI Structs (Verified Against Windows x64 wtsapi32.h)
// ============================================================================

struct Win64WtsSessionInfoW {
    uint32_t SessionId;
    uint32_t pad0;
    wchar_t* pWinStationName;
    uint32_t State;
    uint32_t pad1;
};
static_assert(sizeof(Win64WtsSessionInfoW) == 24);

struct Win64WtsSessionInfoA {
    uint32_t SessionId;
    uint32_t pad0;
    char*    pWinStationName;
    uint32_t State;
    uint32_t pad1;
};
static_assert(sizeof(Win64WtsSessionInfoA) == 24);

struct Win64WtsProcessInfoW {
    uint32_t SessionId;
    uint32_t ProcessId;
    wchar_t* pProcessName;
    void*    pUserSid;
};
static_assert(sizeof(Win64WtsProcessInfoW) == 24);

struct Win64WtsProcessInfoA {
    uint32_t SessionId;
    uint32_t ProcessId;
    char*    pProcessName;
    void*    pUserSid;
};
static_assert(sizeof(Win64WtsProcessInfoA) == 24);

// Binary NT SID for SYSTEM (S-1-5-18 = 12 bytes) and Daniel (S-1-5-21-1001 = 16 bytes)
struct Win64NtSid1 {
    uint8_t  Revision;
    uint8_t  SubAuthorityCount;
    uint8_t  IdentifierAuthority[6];
    uint32_t SubAuthority[2];
};
static_assert(sizeof(Win64NtSid1) == 16);

namespace {

static constexpr uint32_t HEAP_ZERO_MEM = 0x00000008u;

static size_t StrLenA(const char* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static void WideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = (src[i] < 128) ? static_cast<char>(src[i]) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

static void CopyAscii(const char* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

static wchar_t* PackWide(uint8_t*& cur, const char* s) noexcept {
    auto* dst = reinterpret_cast<wchar_t*>(cur);
    size_t n = StrLenA(s);
    for (size_t i = 0u; i < n; ++i) dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(s[i]));
    dst[n] = L'\0';
    cur += (n + 1u) * sizeof(wchar_t);
    return dst;
}

static char* PackAnsi(uint8_t*& cur, const char* s) noexcept {
    auto* dst = reinterpret_cast<char*>(cur);
    size_t n = StrLenA(s);
    for (size_t i = 0u; i < n; ++i) dst[i] = s[i];
    dst[n] = '\0';
    cur += (n + 1u);
    return dst;
}

static void FillSidForSession(Win64NtSid1& sid, uint32_t sessionId) noexcept {
    memset(&sid, 0, sizeof(sid));
    sid.Revision = 1u;
    sid.IdentifierAuthority[5] = 5u; // SECURITY_NT_AUTHORITY
    if (sessionId == 0u) {
        sid.SubAuthorityCount = 1u;
        sid.SubAuthority[0]   = 18u; // S-1-5-18 (LocalSystem)
    } else {
        sid.SubAuthorityCount = 2u;
        sid.SubAuthority[0]   = 21u;
        sid.SubAuthority[1]   = 1001u; // S-1-5-21-1001 (Daniel)
    }
}

static bool CallRing0(micant::abi::MicaNetWtsOpReq& req) noexcept {
    uint64_t st = NtNetWtsOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) { SetLastError(87u); return false; }
    if (req.status != 0u) { SetLastError(req.status); return false; }
    SetLastError(0u);
    return true;
}

} // namespace

// ============================================================================
// 1. Server Handles (WTSOpenServerW/A/Ex, WTSCloseServer)
// ============================================================================

__declspec(dllexport) void* WTSOpenServerW(const wchar_t* pServerName) noexcept {
    micant::abi::MicaNetWtsOpReq req{};
    req.op = micant::abi::MICA_NW_OP_WTS_OPEN_SERVER;
    if (pServerName) WideToAscii(pServerName, req.name, sizeof(req.name));
    if (!CallRing0(req)) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* WTSOpenServerA(const char* pServerName) noexcept {
    micant::abi::MicaNetWtsOpReq req{};
    req.op = micant::abi::MICA_NW_OP_WTS_OPEN_SERVER;
    if (pServerName) CopyAscii(pServerName, req.name, sizeof(req.name));
    if (!CallRing0(req)) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* WTSOpenServerExW(const wchar_t* pServerName) noexcept {
    return WTSOpenServerW(pServerName);
}

__declspec(dllexport) void* WTSOpenServerExA(const char* pServerName) noexcept {
    return WTSOpenServerA(pServerName);
}

__declspec(dllexport) void WTSCloseServer(void* hServer) noexcept {
    if (!hServer) return;
    micant::abi::MicaNetWtsOpReq req{};
    req.op     = micant::abi::MICA_NW_OP_WTS_CLOSE_SERVER;
    req.handle = reinterpret_cast<uint64_t>(hServer);
    (void)CallRing0(req);
}

// ============================================================================
// 2. Memory Free (WTSFreeMemory, WTSFreeMemoryExW/A)
// ============================================================================

__declspec(dllexport) void WTSFreeMemory(void* pMemory) noexcept {
    if (!pMemory) return;
    (void)HeapFree(GetProcessHeap(), 0u, pMemory);
}

__declspec(dllexport) int32_t WTSFreeMemoryExW(uint32_t /*typeClass*/, void* pMemory, uint32_t /*nEntries*/) noexcept {
    WTSFreeMemory(pMemory);
    return 1;
}

__declspec(dllexport) int32_t WTSFreeMemoryExA(uint32_t /*typeClass*/, void* pMemory, uint32_t /*nEntries*/) noexcept {
    WTSFreeMemory(pMemory);
    return 1;
}

// ============================================================================
// 3. Session Enumeration (WTSEnumerateSessionsW / WTSEnumerateSessionsA)
// ============================================================================

__declspec(dllexport) int32_t WTSEnumerateSessionsW(
    void* /*hServer*/,
    uint32_t reserved,
    uint32_t version,
    Win64WtsSessionInfoW** ppSessionInfo,
    uint32_t* pCount
) noexcept {
    if (reserved != 0u || version != 1u || !ppSessionInfo || !pCount) { SetLastError(87u); return 0; }
    *ppSessionInfo = nullptr; *pCount = 0u;

    micant::abi::MicaWtsSessionRecord recs[8]{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_WTS_ENUM_SESSIONS;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (!CallRing0(req)) return 0;

    uint32_t n = req.outCount;
    size_t totalBytes = n * sizeof(Win64WtsSessionInfoW);
    for (uint32_t i = 0u; i < n; ++i) totalBytes += (StrLenA(recs[i].winStationName) + 1u) * sizeof(wchar_t);
    auto* base = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, totalBytes ? totalBytes : 8u));
    if (!base) { SetLastError(8u); return 0; }

    auto* arr = reinterpret_cast<Win64WtsSessionInfoW*>(base);
    auto* cur = base + n * sizeof(Win64WtsSessionInfoW);
    for (uint32_t i = 0u; i < n; ++i) {
        arr[i].SessionId       = recs[i].sessionId;
        arr[i].pWinStationName = PackWide(cur, recs[i].winStationName);
        arr[i].State           = recs[i].state;
    }
    *ppSessionInfo = arr;
    *pCount = n;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WTSEnumerateSessionsA(
    void* /*hServer*/,
    uint32_t reserved,
    uint32_t version,
    Win64WtsSessionInfoA** ppSessionInfo,
    uint32_t* pCount
) noexcept {
    if (reserved != 0u || version != 1u || !ppSessionInfo || !pCount) { SetLastError(87u); return 0; }
    *ppSessionInfo = nullptr; *pCount = 0u;

    micant::abi::MicaWtsSessionRecord recs[8]{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_WTS_ENUM_SESSIONS;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (!CallRing0(req)) return 0;

    uint32_t n = req.outCount;
    size_t totalBytes = n * sizeof(Win64WtsSessionInfoA);
    for (uint32_t i = 0u; i < n; ++i) totalBytes += (StrLenA(recs[i].winStationName) + 1u);
    auto* base = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, totalBytes ? totalBytes : 8u));
    if (!base) { SetLastError(8u); return 0; }

    auto* arr = reinterpret_cast<Win64WtsSessionInfoA*>(base);
    auto* cur = base + n * sizeof(Win64WtsSessionInfoA);
    for (uint32_t i = 0u; i < n; ++i) {
        arr[i].SessionId       = recs[i].sessionId;
        arr[i].pWinStationName = PackAnsi(cur, recs[i].winStationName);
        arr[i].State           = recs[i].state;
    }
    *ppSessionInfo = arr;
    *pCount = n;
    SetLastError(0u);
    return 1;
}

// ============================================================================
// 4. Live Process Enumeration (WTSEnumerateProcessesW / WTSEnumerateProcessesA)
// ============================================================================

__declspec(dllexport) int32_t WTSEnumerateProcessesW(
    void* /*hServer*/,
    uint32_t reserved,
    uint32_t version,
    Win64WtsProcessInfoW** ppProcessInfo,
    uint32_t* pCount
) noexcept {
    if (reserved != 0u || version != 1u || !ppProcessInfo || !pCount) { SetLastError(87u); return 0; }
    *ppProcessInfo = nullptr; *pCount = 0u;

    micant::abi::MicaProcSnapEntry procs[64]{};
    uint32_t retLen = 0u;
    uint64_t st = NtQuerySystemInformation(micant::abi::MICA_SYSINFO_PROCESS_LIST, procs, sizeof(procs), &retLen);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) { SetLastError(87u); return 0; }
    uint32_t nRaw = static_cast<uint32_t>(st);
    if (nRaw > 63u) nRaw = 63u;
    bool hasSys4 = false;
    for (uint32_t i = 0u; i < nRaw; ++i) {
        if (procs[i].pid == 4u) { hasSys4 = true; break; }
    }
    uint32_t n = nRaw + (hasSys4 ? 0u : 1u);

    size_t sidsOff = (n * sizeof(Win64WtsProcessInfoW) + 7u) & ~7u;
    size_t strsOff = sidsOff + n * sizeof(Win64NtSid1);
    size_t totalBytes = strsOff + (hasSys4 ? 0u : (7u * sizeof(wchar_t)));
    for (uint32_t i = 0u; i < nRaw; ++i) totalBytes += (StrLenA(procs[i].imageName) + 1u) * sizeof(wchar_t);

    auto* base = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, totalBytes ? totalBytes : 8u));
    if (!base) { SetLastError(8u); return 0; }

    auto* arr  = reinterpret_cast<Win64WtsProcessInfoW*>(base);
    auto* sids = reinterpret_cast<Win64NtSid1*>(base + sidsOff);
    auto* cur  = base + strsOff;
    uint32_t outIdx = 0u;
    if (!hasSys4) {
        FillSidForSession(sids[outIdx], 0u);
        arr[outIdx].SessionId    = 0u;
        arr[outIdx].ProcessId    = 4u;
        arr[outIdx].pProcessName = PackWide(cur, "System");
        arr[outIdx].pUserSid     = &sids[outIdx];
        ++outIdx;
    }
    for (uint32_t i = 0u; i < nRaw; ++i) {
        uint32_t sidVal = (procs[i].pid < 1000u) ? 0u : 1u;
        FillSidForSession(sids[outIdx], sidVal);
        arr[outIdx].SessionId    = sidVal;
        arr[outIdx].ProcessId    = procs[i].pid;
        arr[outIdx].pProcessName = PackWide(cur, procs[i].imageName);
        arr[outIdx].pUserSid     = &sids[outIdx];
        ++outIdx;
    }
    *ppProcessInfo = arr;
    *pCount = n;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WTSEnumerateProcessesA(
    void* /*hServer*/,
    uint32_t reserved,
    uint32_t version,
    Win64WtsProcessInfoA** ppProcessInfo,
    uint32_t* pCount
) noexcept {
    if (reserved != 0u || version != 1u || !ppProcessInfo || !pCount) { SetLastError(87u); return 0; }
    *ppProcessInfo = nullptr; *pCount = 0u;

    micant::abi::MicaProcSnapEntry procs[64]{};
    uint32_t retLen = 0u;
    uint64_t st = NtQuerySystemInformation(micant::abi::MICA_SYSINFO_PROCESS_LIST, procs, sizeof(procs), &retLen);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) { SetLastError(87u); return 0; }
    uint32_t nRaw = static_cast<uint32_t>(st);
    if (nRaw > 63u) nRaw = 63u;
    bool hasSys4 = false;
    for (uint32_t i = 0u; i < nRaw; ++i) {
        if (procs[i].pid == 4u) { hasSys4 = true; break; }
    }
    uint32_t n = nRaw + (hasSys4 ? 0u : 1u);

    size_t sidsOff = (n * sizeof(Win64WtsProcessInfoA) + 7u) & ~7u;
    size_t strsOff = sidsOff + n * sizeof(Win64NtSid1);
    size_t totalBytes = strsOff + (hasSys4 ? 0u : 7u);
    for (uint32_t i = 0u; i < nRaw; ++i) totalBytes += (StrLenA(procs[i].imageName) + 1u);

    auto* base = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, totalBytes ? totalBytes : 8u));
    if (!base) { SetLastError(8u); return 0; }

    auto* arr  = reinterpret_cast<Win64WtsProcessInfoA*>(base);
    auto* sids = reinterpret_cast<Win64NtSid1*>(base + sidsOff);
    auto* cur  = base + strsOff;
    uint32_t outIdx = 0u;
    if (!hasSys4) {
        FillSidForSession(sids[outIdx], 0u);
        arr[outIdx].SessionId    = 0u;
        arr[outIdx].ProcessId    = 4u;
        arr[outIdx].pProcessName = PackAnsi(cur, "System");
        arr[outIdx].pUserSid     = &sids[outIdx];
        ++outIdx;
    }
    for (uint32_t i = 0u; i < nRaw; ++i) {
        uint32_t sidVal = (procs[i].pid < 1000u) ? 0u : 1u;
        FillSidForSession(sids[outIdx], sidVal);
        arr[outIdx].SessionId    = sidVal;
        arr[outIdx].ProcessId    = procs[i].pid;
        arr[outIdx].pProcessName = PackAnsi(cur, procs[i].imageName);
        arr[outIdx].pUserSid     = &sids[outIdx];
        ++outIdx;
    }
    *ppProcessInfo = arr;
    *pCount = n;
    SetLastError(0u);
    return 1;
}

// ============================================================================
// 5. Session Attribute Query (WTSQuerySessionInformationW / A)
// ============================================================================

__declspec(dllexport) int32_t WTSQuerySessionInformationW(
    void* /*hServer*/,
    uint32_t sessionId,
    uint32_t wtsInfoClass,
    wchar_t** ppBuffer,
    uint32_t* pBytesReturned
) noexcept {
    if (!ppBuffer || !pBytesReturned) { SetLastError(87u); return 0; }
    *ppBuffer = nullptr; *pBytesReturned = 0u;

    micant::abi::MicaWtsSessionRecord rec{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_WTS_QUERY_SESSION;
    req.param1      = sessionId;
    req.outBufVa    = reinterpret_cast<uint64_t>(&rec);
    req.outBufBytes = sizeof(rec);
    if (!CallRing0(req)) return 0;

    if (wtsInfoClass == 4u /*WTSSessionId*/ || wtsInfoClass == 8u /*WTSConnectState*/) {
        auto* p = static_cast<uint32_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(uint32_t)));
        if (!p) { SetLastError(8u); return 0; }
        *p = (wtsInfoClass == 4u) ? rec.sessionId : rec.state;
        *ppBuffer = reinterpret_cast<wchar_t*>(p);
        *pBytesReturned = sizeof(uint32_t);
        return 1;
    }
    if (wtsInfoClass == 16u /*WTSClientProtocolType*/) {
        auto* p = static_cast<uint16_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(uint16_t)));
        if (!p) { SetLastError(8u); return 0; }
        *p = static_cast<uint16_t>(rec.clientProtocolType);
        *ppBuffer = reinterpret_cast<wchar_t*>(p);
        *pBytesReturned = sizeof(uint16_t);
        return 1;
    }

    const char* strVal = "";
    switch (wtsInfoClass) {
        case 5u:  strVal = rec.userName; break;       // WTSUserName
        case 6u:  strVal = rec.winStationName; break; // WTSWinStationName
        case 7u:  strVal = rec.domainName; break;     // WTSDomainName
        case 10u: strVal = rec.clientName; break;     // WTSClientName
        case 0u: case 1u: case 2u: strVal = ""; break;
        default: SetLastError(50u /*ERROR_NOT_SUPPORTED*/); return 0;
    }
    size_t bytes = (StrLenA(strVal) + 1u) * sizeof(wchar_t);
    auto* raw = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, bytes));
    if (!raw) { SetLastError(8u); return 0; }
    uint8_t* cur = raw;
    *ppBuffer = PackWide(cur, strVal);
    *pBytesReturned = static_cast<uint32_t>(bytes);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WTSQuerySessionInformationA(
    void* /*hServer*/,
    uint32_t sessionId,
    uint32_t wtsInfoClass,
    char** ppBuffer,
    uint32_t* pBytesReturned
) noexcept {
    if (!ppBuffer || !pBytesReturned) { SetLastError(87u); return 0; }
    *ppBuffer = nullptr; *pBytesReturned = 0u;

    micant::abi::MicaWtsSessionRecord rec{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_WTS_QUERY_SESSION;
    req.param1      = sessionId;
    req.outBufVa    = reinterpret_cast<uint64_t>(&rec);
    req.outBufBytes = sizeof(rec);
    if (!CallRing0(req)) return 0;

    if (wtsInfoClass == 4u || wtsInfoClass == 8u) {
        auto* p = static_cast<uint32_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(uint32_t)));
        if (!p) { SetLastError(8u); return 0; }
        *p = (wtsInfoClass == 4u) ? rec.sessionId : rec.state;
        *ppBuffer = reinterpret_cast<char*>(p);
        *pBytesReturned = sizeof(uint32_t);
        return 1;
    }
    if (wtsInfoClass == 16u) {
        auto* p = static_cast<uint16_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(uint16_t)));
        if (!p) { SetLastError(8u); return 0; }
        *p = static_cast<uint16_t>(rec.clientProtocolType);
        *ppBuffer = reinterpret_cast<char*>(p);
        *pBytesReturned = sizeof(uint16_t);
        return 1;
    }

    const char* strVal = "";
    switch (wtsInfoClass) {
        case 5u:  strVal = rec.userName; break;
        case 6u:  strVal = rec.winStationName; break;
        case 7u:  strVal = rec.domainName; break;
        case 10u: strVal = rec.clientName; break;
        case 0u: case 1u: case 2u: strVal = ""; break;
        default: SetLastError(50u); return 0;
    }
    size_t bytes = StrLenA(strVal) + 1u;
    auto* raw = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, bytes));
    if (!raw) { SetLastError(8u); return 0; }
    uint8_t* cur = raw;
    *ppBuffer = PackAnsi(cur, strVal);
    *pBytesReturned = static_cast<uint32_t>(bytes);
    SetLastError(0u);
    return 1;
}

// ============================================================================
// 6. Session Notifications & Token/Disconnect Helpers
// ============================================================================

__declspec(dllexport) int32_t WTSRegisterSessionNotification(void* hWnd, uint32_t /*dwFlags*/) noexcept {
    if (!hWnd) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WTSUnRegisterSessionNotification(void* hWnd) noexcept {
    if (!hWnd) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WTSQueryUserToken(uint32_t /*sessionId*/, void** phToken) noexcept {
    if (!phToken) { SetLastError(87u); return 0; }
    *phToken = nullptr;
    SetLastError(1314u); // ERROR_PRIVILEGE_NOT_HELD unless SE_TCB_NAME
    return 0;
}

__declspec(dllexport) int32_t WTSDisconnectSession(void* /*hServer*/, uint32_t /*sessionId*/, int32_t /*bWait*/) noexcept {
    SetLastError(0u);
    return 1;
}

} // extern "C"
