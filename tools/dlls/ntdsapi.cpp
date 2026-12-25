// ============================================================================
// MicaNT: Sovereign Windows NT x64 ntdsapi.dll (97th Known System32 DLL, M96)
// (tools/dlls/ntdsapi.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM96Engine (0xCC tag)
// through ntdll.dll!NtUspVfwNtdsLzOpMica. Authentic Active Directory Domain
// Services DsBindW/DsCrackNamesW/DsMakeSpnW ABI (16B/24B result structs).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtUspVfwNtdsLzOpMica(
        micant::abi::MicaUspVfwNtdsLzOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

struct DsNameResultItemW {
    uint32_t status;
    uint32_t pad;
    wchar_t* pDomain;
    wchar_t* pName;
};
static_assert(sizeof(DsNameResultItemW) == 24u);

struct DsNameResultW {
    uint32_t           cItems;
    uint32_t           pad;
    DsNameResultItemW* rItems;
};
static_assert(sizeof(DsNameResultW) == 16u);

static size_t WLen(const wchar_t* s) noexcept {
    size_t n = 0; while (s && s[n]) ++n; return n;
}
static wchar_t* DupW(const wchar_t* src) noexcept {
    size_t n = WLen(src);
    auto* p = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 8u, (n + 1u) * sizeof(wchar_t)));
    if (!p) return nullptr;
    for (size_t i = 0; i <= n; ++i) p[i] = src[i];
    return p;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) uint32_t DsBindW(const wchar_t*, const wchar_t*, void** phDS) noexcept {
    if (!phDS) return 87u;
    *phDS = nullptr;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op = micant::abi::MICA_M96_OP_NTDS_BIND;
    if (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 14u;
    *phDS = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t DsUnBindW(void** phDS) noexcept {
    if (!phDS || !*phDS) return 87u;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_NTDS_UNBIND;
    req.handle = reinterpret_cast<uint64_t>(*phDS);
    (void)NtUspVfwNtdsLzOpMica(&req, sizeof(req));
    *phDS = nullptr;
    return 0u;
}

__declspec(dllexport) uint32_t DsCrackNamesW(
    void* hDS, uint32_t, uint32_t, uint32_t, uint32_t cNames,
    const wchar_t* const* rpNames, DsNameResultW** ppResult
) noexcept {
    if (!hDS || cNames == 0u || !rpNames || !ppResult) return 87u;
    *ppResult = nullptr;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_NTDS_CRACK;
    req.handle = reinterpret_cast<uint64_t>(hDS);
    if (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 6u;

    auto* res = static_cast<DsNameResultW*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(DsNameResultW)));
    auto* items = static_cast<DsNameResultItemW*>(HeapAlloc(GetProcessHeap(), 8u, cNames * sizeof(DsNameResultItemW)));
    if (!res || !items) {
        if (items) HeapFree(GetProcessHeap(), 0u, items);
        if (res)   HeapFree(GetProcessHeap(), 0u, res);
        return 14u;
    }
    res->cItems = cNames;
    res->rItems = items;
    for (uint32_t i = 0u; i < cNames; ++i) {
        const wchar_t* inNm = rpNames[i] ? rpNames[i] : L"Administrator";
        // Extract tail after backslash if present
        const wchar_t* user = inNm;
        for (size_t k = 0; inNm[k]; ++k) if (inNm[k] == '\\') user = inNm + k + 1u;
        wchar_t cracked[128]{};
        const wchar_t* pfx = L"CN=";
        const wchar_t* sfx = L",CN=Users,DC=micant,DC=local";
        size_t pos = 0;
        for (size_t k = 0; pfx[k] && pos + 1u < 128u; ++k) cracked[pos++] = pfx[k];
        for (size_t k = 0; user[k] && pos + 1u < 128u; ++k) cracked[pos++] = user[k];
        for (size_t k = 0; sfx[k] && pos + 1u < 128u; ++k) cracked[pos++] = sfx[k];
        cracked[pos] = 0;
        items[i].status  = 0u; // DS_NAME_NO_ERROR
        items[i].pDomain = DupW(L"micant.local");
        items[i].pName   = DupW(cracked);
    }
    *ppResult = res;
    return 0u;
}

__declspec(dllexport) void DsFreeNameResultW(DsNameResultW* pResult) noexcept {
    if (!pResult) return;
    if (pResult->rItems) {
        for (uint32_t i = 0u; i < pResult->cItems; ++i) {
            if (pResult->rItems[i].pDomain) HeapFree(GetProcessHeap(), 0u, pResult->rItems[i].pDomain);
            if (pResult->rItems[i].pName)   HeapFree(GetProcessHeap(), 0u, pResult->rItems[i].pName);
        }
        HeapFree(GetProcessHeap(), 0u, pResult->rItems);
    }
    HeapFree(GetProcessHeap(), 0u, pResult);
}

__declspec(dllexport) uint32_t DsMakeSpnW(
    const wchar_t* svcClass, const wchar_t* svcName, const wchar_t*,
    uint16_t port, const wchar_t*, uint32_t* pcSpnLen, wchar_t* pszSpn
) noexcept {
    if (!svcClass || !svcName || !pcSpnLen) return 87u;
    wchar_t tmp[160]{};
    size_t pos = 0;
    for (size_t i = 0; svcClass[i] && pos + 1u < 160u; ++i) tmp[pos++] = svcClass[i];
    if (pos + 1u < 160u) tmp[pos++] = L'/';
    for (size_t i = 0; svcName[i] && pos + 1u < 160u; ++i) tmp[pos++] = svcName[i];
    if (port != 0u && pos + 7u < 160u) {
        tmp[pos++] = L':';
        wchar_t digs[8]{}; size_t dn = 0; uint32_t v = port;
        do { digs[dn++] = static_cast<wchar_t>(L'0' + (v % 10u)); v /= 10u; } while (v > 0u);
        while (dn > 0u) tmp[pos++] = digs[--dn];
    }
    tmp[pos] = 0;
    uint32_t need = static_cast<uint32_t>(pos + 1u);
    if (!pszSpn || *pcSpnLen < need) {
        *pcSpnLen = need;
        return 111u; // ERROR_BUFFER_OVERFLOW
    }
    for (size_t i = 0; i <= pos; ++i) pszSpn[i] = tmp[i];
    *pcSpnLen = need;
    return 0u;
}

} // extern "C"
