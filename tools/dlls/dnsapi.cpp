/**
 * @file dnsapi.cpp
 * @brief Sovereign Windows NT x64 DNS Client API DLL (C:\Windows\System32\dnsapi.dll, 33rd Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, backed by Ring-0
 * BareMetalDnsTrust77Engine (SSN 0x10A) for SMP-safe DNS Resolution & Resolver Cache.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dns_trust77.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll & kernel32.dll (0 Direct Syscalls!) ---
__declspec(dllimport) uint64_t NtDnsTrustOpMica(micant::abi::MicaDnsTrustOpReq* req, uint32_t reqLen) noexcept;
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
// Binary-Exact Win64 DNS_RECORDW / DNS_RECORDA ABI (Verified Against windns.h)
// ============================================================================

struct Win64DnsSrvData {
    void*    pNameTarget;
    uint16_t wPriority;
    uint16_t wWeight;
    uint16_t wPort;
    uint16_t Pad;
};
static_assert(sizeof(Win64DnsSrvData) == 16);

struct Win64DnsMxData {
    void*    pNameExchange;
    uint16_t wPreference;
    uint16_t Pad;
};
static_assert(sizeof(Win64DnsMxData) == 16);

struct Win64DnsTxtData {
    uint32_t dwStringCount;
    uint32_t pad0;
    void*    pStringArray[1];
};
static_assert(sizeof(Win64DnsTxtData) == 16);

struct Win64DnsRecord {
    Win64DnsRecord* pNext;      // +0
    void*           pName;      // +8 (wchar_t* or char*)
    uint16_t        wType;      // +16
    uint16_t        wDataLength;// +18
    uint32_t        Flags;      // +20
    uint32_t        dwTtl;      // +24
    uint32_t        dwReserved; // +28
    union {
        uint32_t        IpAddress;       // DNS_TYPE_A
        uint8_t         Ip6Address[16];  // DNS_TYPE_AAAA
        void*           pNameHost;       // DNS_TYPE_CNAME / PTR
        Win64DnsMxData  MX;
        Win64DnsTxtData TXT;
        Win64DnsSrvData SRV;
        uint8_t         raw[56];
    } Data;                     // +32..87
};
static_assert(sizeof(Win64DnsRecord) == 88);

struct Win64DnsCacheEntry {
    Win64DnsCacheEntry* pNext;
    wchar_t*            pszName;
    uint16_t            wType;
    uint16_t            wDataLength;
    uint32_t            dwFlags;
};

namespace {

static constexpr uint32_t HEAP_ZERO_MEM = 0x00000008u;

static size_t StrLenA(const char* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static size_t StrLenW(const wchar_t* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static char ToLowerA(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static wchar_t ToLowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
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

static uint32_t CallRing0Status(micant::abi::MicaDnsTrustOpReq& req) noexcept {
    uint64_t st = NtDnsTrustOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) return 87u;
    return req.status;
}

static Win64DnsRecord* BuildRecordNode(const micant::abi::MicaDnsRecordEntry& src, bool isWide) noexcept {
    size_t nameLen = StrLenA(src.name);
    size_t tgtLen  = StrLenA(src.target);
    size_t chSz    = isWide ? sizeof(wchar_t) : 1u;
    size_t total   = sizeof(Win64DnsRecord) + (nameLen + 1u + tgtLen + 1u) * chSz + 8u;
    auto* base = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, total));
    if (!base) return nullptr;

    auto* rec = reinterpret_cast<Win64DnsRecord*>(base);
    auto* cur = base + sizeof(Win64DnsRecord);
    rec->pNext   = nullptr;
    rec->pName   = isWide ? static_cast<void*>(PackWide(cur, src.name))
                          : static_cast<void*>(PackAnsi(cur, src.name));
    rec->wType   = src.recordType;
    rec->Flags   = isWide ? 0x00000009u : 0x00000019u; // Answer section + Unicode/ANSI charset
    rec->dwTtl   = src.ttl;

    void* tgtPtr = (tgtLen > 0u)
        ? (isWide ? static_cast<void*>(PackWide(cur, src.target))
                  : static_cast<void*>(PackAnsi(cur, src.target)))
        : nullptr;

    switch (src.recordType) {
        case micant::abi::MICA_DNS_TYPE_A:
            rec->wDataLength   = 4u;
            rec->Data.IpAddress = src.ipv4;
            break;
        case micant::abi::MICA_DNS_TYPE_AAAA:
            rec->wDataLength = 16u;
            memcpy(rec->Data.Ip6Address, src.ipv6, 16u);
            break;
        case micant::abi::MICA_DNS_TYPE_CNAME:
        case micant::abi::MICA_DNS_TYPE_PTR:
            rec->wDataLength    = sizeof(void*);
            rec->Data.pNameHost = tgtPtr;
            break;
        case micant::abi::MICA_DNS_TYPE_MX:
            rec->wDataLength         = sizeof(Win64DnsMxData);
            rec->Data.MX.pNameExchange = tgtPtr;
            rec->Data.MX.wPreference   = src.priority;
            break;
        case micant::abi::MICA_DNS_TYPE_TEXT:
            rec->wDataLength             = sizeof(Win64DnsTxtData);
            rec->Data.TXT.dwStringCount  = 1u;
            rec->Data.TXT.pStringArray[0] = tgtPtr;
            break;
        case micant::abi::MICA_DNS_TYPE_SRV:
            rec->wDataLength          = sizeof(Win64DnsSrvData);
            rec->Data.SRV.pNameTarget = tgtPtr;
            rec->Data.SRV.wPriority   = src.priority;
            rec->Data.SRV.wWeight     = src.weight;
            rec->Data.SRV.wPort       = src.port;
            break;
        default:
            rec->wDataLength = 0u;
            break;
    }
    return rec;
}

static uint32_t QueryImpl(const char* nameAscii, uint16_t wType, bool isWide, Win64DnsRecord** ppResults) noexcept {
    if (!nameAscii || !ppResults) return 87u;
    *ppResults = nullptr;

    micant::abi::MicaDnsRecordEntry recs[16]{};
    micant::abi::MicaDnsTrustOpReq req{};
    req.op          = micant::abi::MICA_DT_OP_DNS_QUERY;
    req.param1      = wType;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    CopyAscii(nameAscii, req.name, sizeof(req.name));

    uint32_t err = CallRing0Status(req);
    if (err != 0u) return err;
    if (req.outCount == 0u) return micant::abi::MICA_DNS_INFO_NO_RECORDS;

    Win64DnsRecord* head = nullptr;
    Win64DnsRecord* tail = nullptr;
    for (uint32_t i = 0u; i < req.outCount; ++i) {
        Win64DnsRecord* node = BuildRecordNode(recs[i], isWide);
        if (!node) {
            while (head) { auto* nxt = head->pNext; HeapFree(GetProcessHeap(), 0u, head); head = nxt; }
            return 8u;
        }
        if (!head) head = node;
        else tail->pNext = node;
        tail = node;
    }
    *ppResults = head;
    return 0u;
}

static uint32_t ValidateNameAscii(const char* name) noexcept {
    if (!name || name[0] == '\0') return 123u; // ERROR_INVALID_NAME
    size_t total = StrLenA(name);
    if (total > 255u) return 123u;
    size_t labelLen = 0u;
    bool nonRfc = false;
    for (size_t i = 0u; i < total; ++i) {
        char c = name[i];
        if (c == '.') {
            if (labelLen == 0u) return 123u;
            labelLen = 0u;
            continue;
        }
        ++labelLen;
        if (labelLen > 63u) return 123u;
        bool isAlnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (isAlnum || c == '-') continue;
        if (c == '_') { nonRfc = true; continue; }
        return 123u; // Invalid character (spaces, slashes, etc.)
    }
    return nonRfc ? micant::abi::MICA_DNS_ERROR_NON_RFC_NAME : 0u;
}

} // namespace

// ============================================================================
// 1. DnsQuery_W / DnsQuery_A / DnsQuery_UTF8 & DnsFree / DnsRecordListFree
// ============================================================================

__declspec(dllexport) uint32_t DnsQuery_W(
    const wchar_t* pszName, uint16_t wType, uint32_t /*options*/,
    void* /*pExtra*/, Win64DnsRecord** ppQueryResults, void** /*pReserved*/
) noexcept {
    if (!pszName || !ppQueryResults) return 87u;
    char nameA[96]{};
    WideToAscii(pszName, nameA, sizeof(nameA));
    return QueryImpl(nameA, wType, true, ppQueryResults);
}

__declspec(dllexport) uint32_t DnsQuery_A(
    const char* pszName, uint16_t wType, uint32_t /*options*/,
    void* /*pExtra*/, Win64DnsRecord** ppQueryResults, void** /*pReserved*/
) noexcept {
    return QueryImpl(pszName, wType, false, ppQueryResults);
}

__declspec(dllexport) uint32_t DnsQuery_UTF8(
    const char* pszName, uint16_t wType, uint32_t options,
    void* pExtra, Win64DnsRecord** ppQueryResults, void** pReserved
) noexcept {
    return DnsQuery_A(pszName, wType, options, pExtra, ppQueryResults, pReserved);
}

__declspec(dllexport) void DnsFree(void* pData, uint32_t freeType) noexcept {
    if (!pData) return;
    if (freeType == 1u /*DnsFreeRecordList*/) {
        auto* cur = static_cast<Win64DnsRecord*>(pData);
        while (cur) {
            auto* nxt = cur->pNext;
            HeapFree(GetProcessHeap(), 0u, cur);
            cur = nxt;
        }
    } else {
        HeapFree(GetProcessHeap(), 0u, pData);
    }
}

__declspec(dllexport) void DnsRecordListFree(void* pRecordList, uint32_t freeType) noexcept {
    DnsFree(pRecordList, freeType ? freeType : 1u);
}

// ============================================================================
// 2. DnsNameCompare_W / A & DnsValidateName_W / A / UTF8
// ============================================================================

__declspec(dllexport) int32_t DnsNameCompare_W(const wchar_t* n1, const wchar_t* n2) noexcept {
    if (!n1 || !n2) return (n1 == n2) ? 1 : 0;
    size_t l1 = StrLenW(n1);
    size_t l2 = StrLenW(n2);
    while (l1 > 0u && n1[l1 - 1u] == L'.') --l1;
    while (l2 > 0u && n2[l2 - 1u] == L'.') --l2;
    if (l1 != l2) return 0;
    for (size_t i = 0u; i < l1; ++i) {
        if (ToLowerW(n1[i]) != ToLowerW(n2[i])) return 0;
    }
    return 1;
}

__declspec(dllexport) int32_t DnsNameCompare_A(const char* n1, const char* n2) noexcept {
    if (!n1 || !n2) return (n1 == n2) ? 1 : 0;
    size_t l1 = StrLenA(n1);
    size_t l2 = StrLenA(n2);
    while (l1 > 0u && n1[l1 - 1u] == '.') --l1;
    while (l2 > 0u && n2[l2 - 1u] == '.') --l2;
    if (l1 != l2) return 0;
    for (size_t i = 0u; i < l1; ++i) {
        if (ToLowerA(n1[i]) != ToLowerA(n2[i])) return 0;
    }
    return 1;
}

__declspec(dllexport) uint32_t DnsValidateName_W(const wchar_t* pwszName, uint32_t /*format*/) noexcept {
    if (!pwszName) return 123u;
    char tmp[260]{};
    WideToAscii(pwszName, tmp, sizeof(tmp));
    return ValidateNameAscii(tmp);
}

__declspec(dllexport) uint32_t DnsValidateName_A(const char* pszName, uint32_t /*format*/) noexcept {
    return ValidateNameAscii(pszName);
}

__declspec(dllexport) uint32_t DnsValidateName_UTF8(const char* pszName, uint32_t format) noexcept {
    return DnsValidateName_A(pszName, format);
}

// ============================================================================
// 3. DnsRecordCompare & DnsRecordCopyEx
// ============================================================================

__declspec(dllexport) int32_t DnsRecordCompare(const Win64DnsRecord* r1, const Win64DnsRecord* r2) noexcept {
    if (!r1 || !r2) return 0;
    if (r1->wType != r2->wType) return 0;
    bool isWide = (r1->Flags & 0x10u) == 0u;
    if (isWide) {
        if (!DnsNameCompare_W(static_cast<const wchar_t*>(r1->pName), static_cast<const wchar_t*>(r2->pName))) return 0;
    } else {
        if (!DnsNameCompare_A(static_cast<const char*>(r1->pName), static_cast<const char*>(r2->pName))) return 0;
    }
    if (r1->wType == micant::abi::MICA_DNS_TYPE_A) return (r1->Data.IpAddress == r2->Data.IpAddress) ? 1 : 0;
    if (r1->wType == micant::abi::MICA_DNS_TYPE_AAAA) {
        for (int i = 0; i < 16; ++i) if (r1->Data.Ip6Address[i] != r2->Data.Ip6Address[i]) return 0;
        return 1;
    }
    if (r1->wType == micant::abi::MICA_DNS_TYPE_SRV) {
        if (r1->Data.SRV.wPort != r2->Data.SRV.wPort || r1->Data.SRV.wPriority != r2->Data.SRV.wPriority) return 0;
        return isWide
            ? DnsNameCompare_W(static_cast<const wchar_t*>(r1->Data.SRV.pNameTarget), static_cast<const wchar_t*>(r2->Data.SRV.pNameTarget))
            : DnsNameCompare_A(static_cast<const char*>(r1->Data.SRV.pNameTarget), static_cast<const char*>(r2->Data.SRV.pNameTarget));
    }
    return 1;
}

__declspec(dllexport) Win64DnsRecord* DnsRecordCopyEx(
    const Win64DnsRecord* pRecord, uint32_t /*charSetIn*/, uint32_t /*charSetOut*/
) noexcept {
    if (!pRecord) return nullptr;
    micant::abi::MicaDnsRecordEntry tmp{};
    tmp.recordType = pRecord->wType;
    tmp.ttl        = pRecord->dwTtl;
    bool isWide = (pRecord->Flags & 0x10u) == 0u;
    if (isWide) WideToAscii(static_cast<const wchar_t*>(pRecord->pName), tmp.name, sizeof(tmp.name));
    else        CopyAscii(static_cast<const char*>(pRecord->pName), tmp.name, sizeof(tmp.name));
    if (tmp.recordType == micant::abi::MICA_DNS_TYPE_A) tmp.ipv4 = pRecord->Data.IpAddress;
    else if (tmp.recordType == micant::abi::MICA_DNS_TYPE_AAAA) memcpy(tmp.ipv6, pRecord->Data.Ip6Address, 16u);
    else if (tmp.recordType == micant::abi::MICA_DNS_TYPE_SRV) {
        tmp.priority = pRecord->Data.SRV.wPriority;
        tmp.weight   = pRecord->Data.SRV.wWeight;
        tmp.port     = pRecord->Data.SRV.wPort;
        if (isWide) WideToAscii(static_cast<const wchar_t*>(pRecord->Data.SRV.pNameTarget), tmp.target, sizeof(tmp.target));
        else        CopyAscii(static_cast<const char*>(pRecord->Data.SRV.pNameTarget), tmp.target, sizeof(tmp.target));
    }
    return BuildRecordNode(tmp, isWide);
}

// ============================================================================
// 4. Resolver Cache Management (Flush, FlushEntry, GetCacheDataTable, Add)
// ============================================================================

__declspec(dllexport) int32_t DnsFlushResolverCache() noexcept {
    micant::abi::MicaDnsTrustOpReq req{};
    req.op = micant::abi::MICA_DT_OP_DNS_CACHE_FLUSH;
    return (CallRing0Status(req) == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t DnsFlushResolverCacheEntry_W(const wchar_t* pszName) noexcept {
    if (!pszName) return 0;
    micant::abi::MicaDnsTrustOpReq req{};
    req.op = micant::abi::MICA_DT_OP_DNS_CACHE_FLUSH_ENTRY;
    WideToAscii(pszName, req.name, sizeof(req.name));
    return (CallRing0Status(req) == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t DnsFlushResolverCacheEntry_A(const char* pszName) noexcept {
    if (!pszName) return 0;
    micant::abi::MicaDnsTrustOpReq req{};
    req.op = micant::abi::MICA_DT_OP_DNS_CACHE_FLUSH_ENTRY;
    CopyAscii(pszName, req.name, sizeof(req.name));
    return (CallRing0Status(req) == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t DnsGetCacheDataTable(Win64DnsCacheEntry** ppEntry) noexcept {
    if (!ppEntry) { SetLastError(87u); return 0; }
    *ppEntry = nullptr;
    micant::abi::MicaDnsRecordEntry recs[20]{};
    micant::abi::MicaDnsTrustOpReq req{};
    req.op          = micant::abi::MICA_DT_OP_DNS_CACHE_LIST;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (CallRing0Status(req) != 0u) return 0;

    Win64DnsCacheEntry* head = nullptr;
    Win64DnsCacheEntry* tail = nullptr;
    for (uint32_t i = 0u; i < req.outCount; ++i) {
        size_t len = StrLenA(recs[i].name);
        size_t sz  = sizeof(Win64DnsCacheEntry) + (len + 1u) * sizeof(wchar_t);
        auto* base = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sz));
        if (!base) break;
        auto* e = reinterpret_cast<Win64DnsCacheEntry*>(base);
        auto* cur = base + sizeof(Win64DnsCacheEntry);
        e->pNext       = nullptr;
        e->pszName     = PackWide(cur, recs[i].name);
        e->wType       = recs[i].recordType;
        e->wDataLength = 0u;
        e->dwFlags     = recs[i].flags;
        if (!head) head = e;
        else tail->pNext = e;
        tail = e;
    }
    *ppEntry = head;
    return (head != nullptr) ? 1 : 0;
}

__declspec(dllexport) uint32_t DnsAddCacheEntryMicaA(
    const char* pszName, uint16_t wType, uint32_t ipv4, uint32_t ttl, const char* target
) noexcept {
    if (!pszName) return 87u;
    micant::abi::MicaDnsTrustOpReq req{};
    req.op     = micant::abi::MICA_DT_OP_DNS_CACHE_ADD;
    req.param1 = wType;
    req.param2 = ipv4;
    req.flags  = ttl;
    CopyAscii(pszName, req.name, sizeof(req.name));
    if (target) CopyAscii(target, req.extra, sizeof(req.extra));
    return CallRing0Status(req);
}

} // extern "C"
