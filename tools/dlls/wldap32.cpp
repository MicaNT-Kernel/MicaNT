// ============================================================================
// MicaNT: Sovereign Windows NT x64 wldap32.dll (88th Known System32 DLL, M94)
// (tools/dlls/wldap32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM94Engine (0xBE tag)
// through ntdll.dll!NtXa2LdapOdbcWusbOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xa2_ldap_odbc_wusb94.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtXa2LdapOdbcWusbOpMica(
        micant::abi::MicaXa2LdapOdbcWusbOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

struct LdapSessionObj {
    uint32_t magic;
    uint32_t port;
    uint64_t kHandle;
};

struct LdapEntryObj {
    uint32_t magic;
    uint32_t count;
    uint32_t index;
    wchar_t  dn[96];
};

static void CopyWide(wchar_t* dst, size_t cap, const wchar_t* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) void* ldap_initW(const wchar_t*, uint32_t portNumber) noexcept {
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_LDAP_INIT;
    req.param1 = portNumber ? portNumber : 389u;
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return nullptr;
    auto* ld = static_cast<LdapSessionObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(LdapSessionObj)));
    if (!ld) {
        req.op = micant::abi::MICA_M94_OP_LDAP_UNBIND;
        (void)NtXa2LdapOdbcWusbOpMica(&req, sizeof(req));
        return nullptr;
    }
    ld->magic   = 0x4C444150u;
    ld->port    = req.param1;
    ld->kHandle = req.handle;
    return ld;
}

__declspec(dllexport) uint32_t ldap_unbind(void* ldRaw) noexcept {
    auto* ld = static_cast<LdapSessionObj*>(ldRaw);
    if (!ld || ld->magic != 0x4C444150u) return 0x59u; // LDAP_PARAM_ERROR
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_LDAP_UNBIND;
    req.handle = ld->kHandle;
    (void)NtXa2LdapOdbcWusbOpMica(&req, sizeof(req));
    ld->magic = 0u;
    HeapFree(GetProcessHeap(), 0u, ld);
    return 0u; // LDAP_SUCCESS
}

__declspec(dllexport) uint32_t ldap_simple_bind_sW(void* ldRaw, const wchar_t*, const wchar_t*) noexcept {
    auto* ld = static_cast<LdapSessionObj*>(ldRaw);
    if (!ld || ld->magic != 0x4C444150u) return 0x59u;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_LDAP_BIND;
    req.handle = ld->kHandle;
    return (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) == 0ULL) ? 0u : 0x51u;
}

__declspec(dllexport) uint32_t ldap_search_sW(
    void* ldRaw, const wchar_t* base, uint32_t, const wchar_t*, wchar_t**, uint32_t, void** res
) noexcept {
    auto* ld = static_cast<LdapSessionObj*>(ldRaw);
    if (!ld || ld->magic != 0x4C444150u || !res) return 0x59u;
    *res = nullptr;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_LDAP_SEARCH;
    req.handle = ld->kHandle;
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL) return 0x51u;
    auto* ent = static_cast<LdapEntryObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(LdapEntryObj)));
    if (!ent) return 0x5Au; // LDAP_NO_MEMORY
    ent->magic = 0x4C4D5347u;
    ent->count = req.outVal1 ? req.outVal1 : 2u;
    ent->index = 0u;
    if (base && base[0]) {
        const wchar_t* pfx = L"CN=MicaNT-DC,";
        size_t pos = 0;
        while (pfx[pos] && pos + 1u < 96u) { ent->dn[pos] = pfx[pos]; ++pos; }
        for (size_t i = 0; base[i] && pos + 1u < 96u; ++i) ent->dn[pos++] = base[i];
        ent->dn[pos] = 0;
    } else {
        CopyWide(ent->dn, 96u, L"CN=MicaNT-DC,DC=micant,DC=local");
    }
    *res = ent;
    return 0u;
}

__declspec(dllexport) uint32_t ldap_count_entries(void*, void* resRaw) noexcept {
    auto* ent = static_cast<LdapEntryObj*>(resRaw);
    if (!ent || ent->magic != 0x4C4D5347u) return 0u;
    return ent->count;
}

__declspec(dllexport) void* ldap_first_entry(void*, void* resRaw) noexcept {
    auto* ent = static_cast<LdapEntryObj*>(resRaw);
    if (!ent || ent->magic != 0x4C4D5347u) return nullptr;
    return ent;
}

__declspec(dllexport) wchar_t* ldap_get_dnW(void*, void* entryRaw) noexcept {
    auto* ent = static_cast<LdapEntryObj*>(entryRaw);
    if (!ent || ent->magic != 0x4C4D5347u) return nullptr;
    size_t n = 0;
    while (ent->dn[n]) ++n;
    auto* out = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 8u, (n + 1u) * sizeof(wchar_t)));
    if (!out) return nullptr;
    for (size_t i = 0; i <= n; ++i) out[i] = ent->dn[i];
    return out;
}

__declspec(dllexport) void ldap_memfreeW(wchar_t* block) noexcept {
    if (block) HeapFree(GetProcessHeap(), 0u, block);
}

__declspec(dllexport) uint32_t ldap_msgfree(void* resRaw) noexcept {
    auto* ent = static_cast<LdapEntryObj*>(resRaw);
    if (!ent || ent->magic != 0x4C4D5347u) return 0u;
    ent->magic = 0u;
    HeapFree(GetProcessHeap(), 0u, ent);
    return 0u;
}

} // extern "C"
