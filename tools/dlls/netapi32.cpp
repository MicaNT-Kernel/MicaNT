/**
 * @file netapi32.cpp
 * @brief Sovereign Windows NT x64 LAN Manager DLL (C:\Windows\System32\netapi32.dll, 29th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, backed by Ring-0 BareMetalNetWtsEngine
 * via NtNetWtsOpMica (SSN 0x106). Implements exact Win64 LAN Manager ABI (NetApiBuffer*, NetUser*,
 * NetLocalGroup*, NetServerGetInfo, NetWkstaGetInfo, NetShare*, NetGetJoinInformation, NetGetDCName,
 * NetValidateName).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_wts.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll & kernel32.dll (0 Direct Syscalls!) ---
__declspec(dllimport) uint64_t NtNetWtsOpMica(micant::abi::MicaNetWtsOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*    HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) size_t   HeapSize(void* hHeap, uint32_t dwFlags, const void* lpMem) noexcept;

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
// Binary-Exact Win64 LAN Manager ABI Structs (Verified Against Windows x64 lm.h)
// ============================================================================

struct Win64UserInfo0 {
    wchar_t* usri0_name;
};
static_assert(sizeof(Win64UserInfo0) == 8);

struct Win64UserInfo1 {
    wchar_t* usri1_name;
    wchar_t* usri1_password;
    uint32_t usri1_password_age;
    uint32_t usri1_priv;
    wchar_t* usri1_home_dir;
    wchar_t* usri1_comment;
    uint32_t usri1_flags;
    uint32_t pad0;
    wchar_t* usri1_script_path;
};
static_assert(sizeof(Win64UserInfo1) == 56);

struct Win64UserInfo10 {
    wchar_t* usri10_name;
    wchar_t* usri10_comment;
    wchar_t* usri10_usr_comment;
    wchar_t* usri10_full_name;
};
static_assert(sizeof(Win64UserInfo10) == 32);

struct Win64LocalGroupInfo0 {
    wchar_t* lgrpi0_name;
};
static_assert(sizeof(Win64LocalGroupInfo0) == 8);

struct Win64LocalGroupInfo1 {
    wchar_t* lgrpi1_name;
    wchar_t* lgrpi1_comment;
};
static_assert(sizeof(Win64LocalGroupInfo1) == 16);

struct Win64LocalGroupUsersInfo0 {
    wchar_t* lgrui0_name;
};
static_assert(sizeof(Win64LocalGroupUsersInfo0) == 8);

struct Win64LocalGroupMembersInfo3 {
    wchar_t* lgrmi3_domainandname;
};
static_assert(sizeof(Win64LocalGroupMembersInfo3) == 8);

struct Win64ServerInfo100 {
    uint32_t sv100_platform_id;
    uint32_t pad0;
    wchar_t* sv100_name;
};
static_assert(sizeof(Win64ServerInfo100) == 16);

struct Win64ServerInfo101 {
    uint32_t sv101_platform_id;
    uint32_t pad0;
    wchar_t* sv101_name;
    uint32_t sv101_version_major;
    uint32_t sv101_version_minor;
    uint32_t sv101_type;
    uint32_t pad1;
    wchar_t* sv101_comment;
};
static_assert(sizeof(Win64ServerInfo101) == 40);

struct Win64WkstaInfo100 {
    uint32_t wki100_platform_id;
    uint32_t pad0;
    wchar_t* wki100_computername;
    wchar_t* wki100_langroup;
    uint32_t wki100_ver_major;
    uint32_t wki100_ver_minor;
};
static_assert(sizeof(Win64WkstaInfo100) == 32);

struct Win64WkstaInfo102 {
    uint32_t wki102_platform_id;
    uint32_t pad0;
    wchar_t* wki102_computername;
    wchar_t* wki102_langroup;
    uint32_t wki102_ver_major;
    uint32_t wki102_ver_minor;
    wchar_t* wki102_lanroot;
    uint32_t wki102_logged_on_users;
    uint32_t pad1;
};
static_assert(sizeof(Win64WkstaInfo102) == 48);

struct Win64ShareInfo0 {
    wchar_t* shi0_netname;
};
static_assert(sizeof(Win64ShareInfo0) == 8);

struct Win64ShareInfo1 {
    wchar_t* shi1_netname;
    uint32_t shi1_type;
    uint32_t pad0;
    wchar_t* shi1_remark;
};
static_assert(sizeof(Win64ShareInfo1) == 24);

struct Win64ShareInfo2 {
    wchar_t* shi2_netname;
    uint32_t shi2_type;
    uint32_t pad0;
    wchar_t* shi2_remark;
    uint32_t shi2_permissions;
    uint32_t shi2_max_uses;
    uint32_t shi2_current_uses;
    uint32_t pad1;
    wchar_t* shi2_path;
    wchar_t* shi2_passwd;
};
static_assert(sizeof(Win64ShareInfo2) == 56);

namespace {

static constexpr uint32_t HEAP_ZERO_MEM       = 0x00000008u;
static constexpr uint32_t ERR_INVALID_PARAM   = 87u;
static constexpr uint32_t ERR_INVALID_LEVEL   = 124u;
static constexpr uint32_t ERR_NOT_ENOUGH_MEM  = 8u;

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

static wchar_t* PackAsciiAsWide(uint8_t*& cursor, const char* s) noexcept {
    auto* dst = reinterpret_cast<wchar_t*>(cursor);
    size_t len = StrLenA(s);
    for (size_t i = 0u; i < len; ++i) dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(s[i]));
    dst[len] = L'\0';
    cursor += (len + 1u) * sizeof(wchar_t);
    return dst;
}

static size_t WideBytes(const char* s) noexcept {
    return (StrLenA(s) + 1u) * sizeof(wchar_t);
}

static uint32_t CallRing0(micant::abi::MicaNetWtsOpReq& req) noexcept {
    uint64_t st = NtNetWtsOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) return ERR_INVALID_PARAM;
    return req.status;
}

} // namespace

// ============================================================================
// 1. NetApiBuffer* Family (Heap-Backed Win64 Single-Buffer Allocator)
// ============================================================================

__declspec(dllexport) uint32_t NetApiBufferAllocate(uint32_t byteCount, void** buffer) noexcept {
    if (!buffer) return ERR_INVALID_PARAM;
    *buffer = nullptr;
    size_t allocSz = (byteCount == 0u) ? 8u : static_cast<size_t>(byteCount);
    void* p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, allocSz);
    if (!p) return ERR_NOT_ENOUGH_MEM;
    *buffer = p;
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetApiBufferFree(void* buffer) noexcept {
    if (!buffer) return micant::abi::MICA_NERR_SUCCESS;
    return HeapFree(GetProcessHeap(), 0u, buffer) ? micant::abi::MICA_NERR_SUCCESS : ERR_INVALID_PARAM;
}

__declspec(dllexport) uint32_t NetApiBufferReallocate(void* oldBuffer, uint32_t newByteCount, void** newBuffer) noexcept {
    if (!newBuffer) return ERR_INVALID_PARAM;
    if (!oldBuffer) return NetApiBufferAllocate(newByteCount, newBuffer);
    size_t sz = (newByteCount == 0u) ? 8u : static_cast<size_t>(newByteCount);
    void* p = HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEM, oldBuffer, sz);
    if (!p) return ERR_NOT_ENOUGH_MEM;
    *newBuffer = p;
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetApiBufferSize(void* buffer, uint32_t* byteCount) noexcept {
    if (!buffer || !byteCount) return ERR_INVALID_PARAM;
    size_t sz = HeapSize(GetProcessHeap(), 0u, buffer);
    if (sz == static_cast<size_t>(-1)) return ERR_INVALID_PARAM;
    *byteCount = static_cast<uint32_t>(sz);
    return micant::abi::MICA_NERR_SUCCESS;
}

// ============================================================================
// 2. Local Users (NetUserEnum, NetUserGetInfo, NetUserAdd, NetUserDel, NetUserGetLocalGroups)
// ============================================================================

__declspec(dllexport) uint32_t NetUserEnum(
    const wchar_t* /*servername*/,
    uint32_t level,
    uint32_t /*filter*/,
    uint8_t** bufptr,
    uint32_t /*prefmaxlen*/,
    uint32_t* entriesread,
    uint32_t* totalentries,
    uint32_t* resume_handle
) noexcept {
    if (!bufptr || !entriesread || !totalentries) return ERR_INVALID_PARAM;
    *bufptr = nullptr; *entriesread = 0u; *totalentries = 0u;
    if (resume_handle) *resume_handle = 0u;
    if (level != 0u && level != 1u && level != 10u) return ERR_INVALID_LEVEL;

    micant::abi::MicaLmUserRecord recs[12]{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_LM_ENUM_USERS;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    uint32_t st = CallRing0(req);
    if (st != 0u) return st;

    uint32_t n = req.outCount;
    size_t elemSz = (level == 0u) ? sizeof(Win64UserInfo0)
                  : (level == 1u) ? sizeof(Win64UserInfo1) : sizeof(Win64UserInfo10);
    size_t totalBytes = n * elemSz;
    for (uint32_t i = 0u; i < n; ++i) {
        totalBytes += WideBytes(recs[i].name);
        if (level == 1u) {
            totalBytes += WideBytes(recs[i].homeDir) + WideBytes(recs[i].comment) + WideBytes("");
        } else if (level == 10u) {
            totalBytes += WideBytes(recs[i].comment) + WideBytes("") + WideBytes(recs[i].fullName);
        }
    }
    void* raw = nullptr;
    st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;

    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + n * elemSz;
    for (uint32_t i = 0u; i < n; ++i) {
        if (level == 0u) {
            auto* arr = reinterpret_cast<Win64UserInfo0*>(base);
            arr[i].usri0_name = PackAsciiAsWide(strCur, recs[i].name);
        } else if (level == 1u) {
            auto* arr = reinterpret_cast<Win64UserInfo1*>(base);
            arr[i].usri1_name         = PackAsciiAsWide(strCur, recs[i].name);
            arr[i].usri1_password     = nullptr;
            arr[i].usri1_password_age = recs[i].passwordAge;
            arr[i].usri1_priv         = recs[i].privLevel;
            arr[i].usri1_home_dir     = PackAsciiAsWide(strCur, recs[i].homeDir);
            arr[i].usri1_comment      = PackAsciiAsWide(strCur, recs[i].comment);
            arr[i].usri1_flags        = recs[i].flags;
            arr[i].usri1_script_path  = PackAsciiAsWide(strCur, "");
        } else {
            auto* arr = reinterpret_cast<Win64UserInfo10*>(base);
            arr[i].usri10_name        = PackAsciiAsWide(strCur, recs[i].name);
            arr[i].usri10_comment     = PackAsciiAsWide(strCur, recs[i].comment);
            arr[i].usri10_usr_comment = PackAsciiAsWide(strCur, "");
            arr[i].usri10_full_name   = PackAsciiAsWide(strCur, recs[i].fullName);
        }
    }
    *bufptr = base;
    *entriesread  = n;
    *totalentries = req.totalCount;
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetUserGetInfo(
    const wchar_t* /*servername*/,
    const wchar_t* username,
    uint32_t level,
    uint8_t** bufptr
) noexcept {
    if (!username || !bufptr) return ERR_INVALID_PARAM;
    *bufptr = nullptr;
    if (level != 0u && level != 1u && level != 10u) return ERR_INVALID_LEVEL;

    micant::abi::MicaLmUserRecord rec{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_LM_GET_USER;
    req.outBufVa    = reinterpret_cast<uint64_t>(&rec);
    req.outBufBytes = sizeof(rec);
    WideToAscii(username, req.name, sizeof(req.name));
    uint32_t st = CallRing0(req);
    if (st != 0u) return st;

    size_t elemSz = (level == 0u) ? sizeof(Win64UserInfo0)
                  : (level == 1u) ? sizeof(Win64UserInfo1) : sizeof(Win64UserInfo10);
    size_t totalBytes = elemSz + WideBytes(rec.name) + WideBytes(rec.homeDir) +
                        WideBytes(rec.comment) + WideBytes(rec.fullName) + 16u;
    void* raw = nullptr;
    st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;
    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + elemSz;
    if (level == 0u) {
        reinterpret_cast<Win64UserInfo0*>(base)->usri0_name = PackAsciiAsWide(strCur, rec.name);
    } else if (level == 1u) {
        auto* u = reinterpret_cast<Win64UserInfo1*>(base);
        u->usri1_name         = PackAsciiAsWide(strCur, rec.name);
        u->usri1_password     = nullptr;
        u->usri1_password_age = rec.passwordAge;
        u->usri1_priv         = rec.privLevel;
        u->usri1_home_dir     = PackAsciiAsWide(strCur, rec.homeDir);
        u->usri1_comment      = PackAsciiAsWide(strCur, rec.comment);
        u->usri1_flags        = rec.flags;
        u->usri1_script_path  = PackAsciiAsWide(strCur, "");
    } else {
        auto* u = reinterpret_cast<Win64UserInfo10*>(base);
        u->usri10_name        = PackAsciiAsWide(strCur, rec.name);
        u->usri10_comment     = PackAsciiAsWide(strCur, rec.comment);
        u->usri10_usr_comment = PackAsciiAsWide(strCur, "");
        u->usri10_full_name   = PackAsciiAsWide(strCur, rec.fullName);
    }
    *bufptr = base;
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetUserAdd(
    const wchar_t* /*servername*/,
    uint32_t level,
    uint8_t* buf,
    uint32_t* parm_err
) noexcept {
    if (parm_err) *parm_err = 0u;
    if (!buf) return ERR_INVALID_PARAM;
    if (level != 1u) return ERR_INVALID_LEVEL;
    const auto* u1 = reinterpret_cast<const Win64UserInfo1*>(buf);
    if (!u1->usri1_name) return ERR_INVALID_PARAM;

    micant::abi::MicaNetWtsOpReq req{};
    req.op     = micant::abi::MICA_NW_OP_LM_ADD_USER;
    req.param1 = u1->usri1_priv;
    req.param2 = u1->usri1_flags;
    WideToAscii(u1->usri1_name, req.name, sizeof(req.name));
    if (u1->usri1_comment)  WideToAscii(u1->usri1_comment,  req.text1, sizeof(req.text1));
    if (u1->usri1_home_dir) WideToAscii(u1->usri1_home_dir, req.text2, sizeof(req.text2));
    return CallRing0(req);
}

__declspec(dllexport) uint32_t NetUserDel(
    const wchar_t* /*servername*/,
    const wchar_t* username
) noexcept {
    if (!username) return ERR_INVALID_PARAM;
    micant::abi::MicaNetWtsOpReq req{};
    req.op = micant::abi::MICA_NW_OP_LM_DEL_USER;
    WideToAscii(username, req.name, sizeof(req.name));
    return CallRing0(req);
}

__declspec(dllexport) uint32_t NetUserGetLocalGroups(
    const wchar_t* /*servername*/,
    const wchar_t* username,
    uint32_t level,
    uint32_t /*flags*/,
    uint8_t** bufptr,
    uint32_t /*prefmaxlen*/,
    uint32_t* entriesread,
    uint32_t* totalentries
) noexcept {
    if (!username || !bufptr || !entriesread || !totalentries) return ERR_INVALID_PARAM;
    *bufptr = nullptr; *entriesread = 0u; *totalentries = 0u;
    if (level != 0u) return ERR_INVALID_LEVEL;

    micant::abi::MicaLmGroupRecord recs[16]{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_LM_ENUM_USER_GROUPS;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    WideToAscii(username, req.name, sizeof(req.name));
    uint32_t st = CallRing0(req);
    if (st != 0u) return st;

    uint32_t n = req.outCount;
    size_t totalBytes = n * sizeof(Win64LocalGroupUsersInfo0);
    for (uint32_t i = 0u; i < n; ++i) totalBytes += WideBytes(recs[i].name);
    void* raw = nullptr;
    st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;
    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + n * sizeof(Win64LocalGroupUsersInfo0);
    auto* arr    = reinterpret_cast<Win64LocalGroupUsersInfo0*>(base);
    for (uint32_t i = 0u; i < n; ++i) arr[i].lgrui0_name = PackAsciiAsWide(strCur, recs[i].name);
    *bufptr = base;
    *entriesread  = n;
    *totalentries = req.totalCount;
    return micant::abi::MICA_NERR_SUCCESS;
}

// ============================================================================
// 3. Local Groups (NetLocalGroupEnum, Add, Del, GetMembers)
// ============================================================================

__declspec(dllexport) uint32_t NetLocalGroupEnum(
    const wchar_t* /*servername*/,
    uint32_t level,
    uint8_t** bufptr,
    uint32_t /*prefmaxlen*/,
    uint32_t* entriesread,
    uint32_t* totalentries,
    uintptr_t* resumehandle
) noexcept {
    if (!bufptr || !entriesread || !totalentries) return ERR_INVALID_PARAM;
    *bufptr = nullptr; *entriesread = 0u; *totalentries = 0u;
    if (resumehandle) *resumehandle = 0u;
    if (level != 0u && level != 1u) return ERR_INVALID_LEVEL;

    micant::abi::MicaLmGroupRecord recs[16]{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_LM_ENUM_GROUPS;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    uint32_t st = CallRing0(req);
    if (st != 0u) return st;

    uint32_t n = req.outCount;
    size_t elemSz = (level == 0u) ? sizeof(Win64LocalGroupInfo0) : sizeof(Win64LocalGroupInfo1);
    size_t totalBytes = n * elemSz;
    for (uint32_t i = 0u; i < n; ++i) {
        totalBytes += WideBytes(recs[i].name);
        if (level == 1u) totalBytes += WideBytes(recs[i].comment);
    }
    void* raw = nullptr;
    st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;
    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + n * elemSz;
    for (uint32_t i = 0u; i < n; ++i) {
        if (level == 0u) {
            reinterpret_cast<Win64LocalGroupInfo0*>(base)[i].lgrpi0_name = PackAsciiAsWide(strCur, recs[i].name);
        } else {
            auto* arr = reinterpret_cast<Win64LocalGroupInfo1*>(base);
            arr[i].lgrpi1_name    = PackAsciiAsWide(strCur, recs[i].name);
            arr[i].lgrpi1_comment = PackAsciiAsWide(strCur, recs[i].comment);
        }
    }
    *bufptr = base;
    *entriesread  = n;
    *totalentries = req.totalCount;
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetLocalGroupAdd(
    const wchar_t* /*servername*/,
    uint32_t level,
    uint8_t* buf,
    uint32_t* parm_err
) noexcept {
    if (parm_err) *parm_err = 0u;
    if (!buf) return ERR_INVALID_PARAM;
    if (level != 0u && level != 1u) return ERR_INVALID_LEVEL;
    micant::abi::MicaNetWtsOpReq req{};
    req.op = micant::abi::MICA_NW_OP_LM_ADD_GROUP;
    if (level == 0u) {
        const auto* g0 = reinterpret_cast<const Win64LocalGroupInfo0*>(buf);
        if (!g0->lgrpi0_name) return ERR_INVALID_PARAM;
        WideToAscii(g0->lgrpi0_name, req.name, sizeof(req.name));
    } else {
        const auto* g1 = reinterpret_cast<const Win64LocalGroupInfo1*>(buf);
        if (!g1->lgrpi1_name) return ERR_INVALID_PARAM;
        WideToAscii(g1->lgrpi1_name, req.name, sizeof(req.name));
        if (g1->lgrpi1_comment) WideToAscii(g1->lgrpi1_comment, req.text1, sizeof(req.text1));
    }
    return CallRing0(req);
}

__declspec(dllexport) uint32_t NetLocalGroupDel(
    const wchar_t* /*servername*/,
    const wchar_t* groupname
) noexcept {
    if (!groupname) return ERR_INVALID_PARAM;
    micant::abi::MicaNetWtsOpReq req{};
    req.op = micant::abi::MICA_NW_OP_LM_DEL_GROUP;
    WideToAscii(groupname, req.name, sizeof(req.name));
    return CallRing0(req);
}

__declspec(dllexport) uint32_t NetLocalGroupGetMembers(
    const wchar_t* /*servername*/,
    const wchar_t* localgroupname,
    uint32_t level,
    uint8_t** bufptr,
    uint32_t /*prefmaxlen*/,
    uint32_t* entriesread,
    uint32_t* totalentries,
    uintptr_t* resumehandle
) noexcept {
    if (!localgroupname || !bufptr || !entriesread || !totalentries) return ERR_INVALID_PARAM;
    *bufptr = nullptr; *entriesread = 0u; *totalentries = 0u;
    if (resumehandle) *resumehandle = 0u;
    if (level != 3u) return ERR_INVALID_LEVEL;

    static constexpr const char* kAdminMembers[2] = { "MICANT\\Administrator", "MICANT\\Daniel" };
    size_t totalBytes = 2u * sizeof(Win64LocalGroupMembersInfo3) + WideBytes(kAdminMembers[0]) + WideBytes(kAdminMembers[1]);
    void* raw = nullptr;
    uint32_t st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;
    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + 2u * sizeof(Win64LocalGroupMembersInfo3);
    auto* arr    = reinterpret_cast<Win64LocalGroupMembersInfo3*>(base);
    arr[0].lgrmi3_domainandname = PackAsciiAsWide(strCur, kAdminMembers[0]);
    arr[1].lgrmi3_domainandname = PackAsciiAsWide(strCur, kAdminMembers[1]);
    *bufptr = base;
    *entriesread = 2u;
    *totalentries = 2u;
    return micant::abi::MICA_NERR_SUCCESS;
}

// ============================================================================
// 4. Server & Workstation Info (NetServerGetInfo, NetWkstaGetInfo)
// ============================================================================

__declspec(dllexport) uint32_t NetServerGetInfo(
    const wchar_t* /*servername*/,
    uint32_t level,
    uint8_t** bufptr
) noexcept {
    if (!bufptr) return ERR_INVALID_PARAM;
    *bufptr = nullptr;
    if (level != 100u && level != 101u) return ERR_INVALID_LEVEL;

    micant::abi::MicaLmServerInfo info{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_LM_SERVER_INFO;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    uint32_t st = CallRing0(req);
    if (st != 0u) return st;

    size_t elemSz = (level == 100u) ? sizeof(Win64ServerInfo100) : sizeof(Win64ServerInfo101);
    size_t totalBytes = elemSz + WideBytes(info.computerName) + WideBytes(info.comment);
    void* raw = nullptr;
    st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;
    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + elemSz;
    if (level == 100u) {
        auto* s = reinterpret_cast<Win64ServerInfo100*>(base);
        s->sv100_platform_id = info.platformId;
        s->sv100_name        = PackAsciiAsWide(strCur, info.computerName);
    } else {
        auto* s = reinterpret_cast<Win64ServerInfo101*>(base);
        s->sv101_platform_id   = info.platformId;
        s->sv101_name          = PackAsciiAsWide(strCur, info.computerName);
        s->sv101_version_major = info.verMajor;
        s->sv101_version_minor = info.verMinor;
        s->sv101_type          = info.serverType;
        s->sv101_comment       = PackAsciiAsWide(strCur, info.comment);
    }
    *bufptr = base;
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetWkstaGetInfo(
    const wchar_t* /*servername*/,
    uint32_t level,
    uint8_t** bufptr
) noexcept {
    if (!bufptr) return ERR_INVALID_PARAM;
    *bufptr = nullptr;
    if (level != 100u && level != 102u) return ERR_INVALID_LEVEL;

    micant::abi::MicaLmServerInfo info{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_LM_SERVER_INFO;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    uint32_t st = CallRing0(req);
    if (st != 0u) return st;

    size_t elemSz = (level == 100u) ? sizeof(Win64WkstaInfo100) : sizeof(Win64WkstaInfo102);
    size_t totalBytes = elemSz + WideBytes(info.computerName) + WideBytes(info.lanGroup) + WideBytes(info.lanRoot);
    void* raw = nullptr;
    st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;
    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + elemSz;
    if (level == 100u) {
        auto* w = reinterpret_cast<Win64WkstaInfo100*>(base);
        w->wki100_platform_id  = info.platformId;
        w->wki100_computername = PackAsciiAsWide(strCur, info.computerName);
        w->wki100_langroup     = PackAsciiAsWide(strCur, info.lanGroup);
        w->wki100_ver_major    = info.verMajor;
        w->wki100_ver_minor    = info.verMinor;
    } else {
        auto* w = reinterpret_cast<Win64WkstaInfo102*>(base);
        w->wki102_platform_id     = info.platformId;
        w->wki102_computername    = PackAsciiAsWide(strCur, info.computerName);
        w->wki102_langroup        = PackAsciiAsWide(strCur, info.lanGroup);
        w->wki102_ver_major       = info.verMajor;
        w->wki102_ver_minor       = info.verMinor;
        w->wki102_lanroot         = PackAsciiAsWide(strCur, info.lanRoot);
        w->wki102_logged_on_users = info.loggedOnUsers;
    }
    *bufptr = base;
    return micant::abi::MICA_NERR_SUCCESS;
}

// ============================================================================
// 5. Network Shares (NetShareEnum, NetShareGetInfo, NetShareAdd, NetShareDel)
// ============================================================================

__declspec(dllexport) uint32_t NetShareEnum(
    const wchar_t* /*servername*/,
    uint32_t level,
    uint8_t** bufptr,
    uint32_t /*prefmaxlen*/,
    uint32_t* entriesread,
    uint32_t* totalentries,
    uint32_t* resume_handle
) noexcept {
    if (!bufptr || !entriesread || !totalentries) return ERR_INVALID_PARAM;
    *bufptr = nullptr; *entriesread = 0u; *totalentries = 0u;
    if (resume_handle) *resume_handle = 0u;
    if (level != 0u && level != 1u && level != 2u) return ERR_INVALID_LEVEL;

    micant::abi::MicaLmShareRecord recs[12]{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_LM_ENUM_SHARES;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    uint32_t st = CallRing0(req);
    if (st != 0u) return st;

    uint32_t n = req.outCount;
    size_t elemSz = (level == 0u) ? sizeof(Win64ShareInfo0)
                  : (level == 1u) ? sizeof(Win64ShareInfo1) : sizeof(Win64ShareInfo2);
    size_t totalBytes = n * elemSz;
    for (uint32_t i = 0u; i < n; ++i) {
        totalBytes += WideBytes(recs[i].netName);
        if (level >= 1u) totalBytes += WideBytes(recs[i].remark);
        if (level == 2u) totalBytes += WideBytes(recs[i].path);
    }
    void* raw = nullptr;
    st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;
    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + n * elemSz;
    for (uint32_t i = 0u; i < n; ++i) {
        if (level == 0u) {
            reinterpret_cast<Win64ShareInfo0*>(base)[i].shi0_netname = PackAsciiAsWide(strCur, recs[i].netName);
        } else if (level == 1u) {
            auto* arr = reinterpret_cast<Win64ShareInfo1*>(base);
            arr[i].shi1_netname = PackAsciiAsWide(strCur, recs[i].netName);
            arr[i].shi1_type    = recs[i].shareType;
            arr[i].shi1_remark  = PackAsciiAsWide(strCur, recs[i].remark);
        } else {
            auto* arr = reinterpret_cast<Win64ShareInfo2*>(base);
            arr[i].shi2_netname      = PackAsciiAsWide(strCur, recs[i].netName);
            arr[i].shi2_type         = recs[i].shareType;
            arr[i].shi2_remark       = PackAsciiAsWide(strCur, recs[i].remark);
            arr[i].shi2_permissions  = recs[i].permissions;
            arr[i].shi2_max_uses     = recs[i].maxUses;
            arr[i].shi2_current_uses = recs[i].currentUses;
            arr[i].shi2_path         = PackAsciiAsWide(strCur, recs[i].path);
            arr[i].shi2_passwd       = nullptr;
        }
    }
    *bufptr = base;
    *entriesread  = n;
    *totalentries = req.totalCount;
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetShareGetInfo(
    const wchar_t* /*servername*/,
    const wchar_t* netname,
    uint32_t level,
    uint8_t** bufptr
) noexcept {
    if (!netname || !bufptr) return ERR_INVALID_PARAM;
    *bufptr = nullptr;
    if (level != 0u && level != 1u && level != 2u) return ERR_INVALID_LEVEL;

    micant::abi::MicaLmShareRecord rec{};
    micant::abi::MicaNetWtsOpReq req{};
    req.op          = micant::abi::MICA_NW_OP_LM_GET_SHARE;
    req.outBufVa    = reinterpret_cast<uint64_t>(&rec);
    req.outBufBytes = sizeof(rec);
    WideToAscii(netname, req.name, sizeof(req.name));
    uint32_t st = CallRing0(req);
    if (st != 0u) return st;

    size_t elemSz = (level == 0u) ? sizeof(Win64ShareInfo0)
                  : (level == 1u) ? sizeof(Win64ShareInfo1) : sizeof(Win64ShareInfo2);
    size_t totalBytes = elemSz + WideBytes(rec.netName) + WideBytes(rec.remark) + WideBytes(rec.path);
    void* raw = nullptr;
    st = NetApiBufferAllocate(static_cast<uint32_t>(totalBytes), &raw);
    if (st != 0u) return st;
    auto* base   = static_cast<uint8_t*>(raw);
    auto* strCur = base + elemSz;
    if (level == 0u) {
        reinterpret_cast<Win64ShareInfo0*>(base)->shi0_netname = PackAsciiAsWide(strCur, rec.netName);
    } else if (level == 1u) {
        auto* s = reinterpret_cast<Win64ShareInfo1*>(base);
        s->shi1_netname = PackAsciiAsWide(strCur, rec.netName);
        s->shi1_type    = rec.shareType;
        s->shi1_remark  = PackAsciiAsWide(strCur, rec.remark);
    } else {
        auto* s = reinterpret_cast<Win64ShareInfo2*>(base);
        s->shi2_netname      = PackAsciiAsWide(strCur, rec.netName);
        s->shi2_type         = rec.shareType;
        s->shi2_remark       = PackAsciiAsWide(strCur, rec.remark);
        s->shi2_permissions  = rec.permissions;
        s->shi2_max_uses     = rec.maxUses;
        s->shi2_current_uses = rec.currentUses;
        s->shi2_path         = PackAsciiAsWide(strCur, rec.path);
        s->shi2_passwd       = nullptr;
    }
    *bufptr = base;
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetShareAdd(
    const wchar_t* /*servername*/,
    uint32_t level,
    uint8_t* buf,
    uint32_t* parm_err
) noexcept {
    if (parm_err) *parm_err = 0u;
    if (!buf) return ERR_INVALID_PARAM;
    if (level != 2u) return ERR_INVALID_LEVEL;
    const auto* s2 = reinterpret_cast<const Win64ShareInfo2*>(buf);
    if (!s2->shi2_netname) return ERR_INVALID_PARAM;

    micant::abi::MicaNetWtsOpReq req{};
    req.op     = micant::abi::MICA_NW_OP_LM_ADD_SHARE;
    req.param1 = s2->shi2_type;
    req.param2 = s2->shi2_permissions;
    WideToAscii(s2->shi2_netname, req.name, sizeof(req.name));
    if (s2->shi2_remark) WideToAscii(s2->shi2_remark, req.text1, sizeof(req.text1));
    if (s2->shi2_path)   WideToAscii(s2->shi2_path,   req.text2, sizeof(req.text2));
    return CallRing0(req);
}

__declspec(dllexport) uint32_t NetShareDel(
    const wchar_t* /*servername*/,
    const wchar_t* netname,
    uint32_t /*reserved*/
) noexcept {
    if (!netname) return ERR_INVALID_PARAM;
    micant::abi::MicaNetWtsOpReq req{};
    req.op = micant::abi::MICA_NW_OP_LM_DEL_SHARE;
    WideToAscii(netname, req.name, sizeof(req.name));
    return CallRing0(req);
}

// ============================================================================
// 6. Domain/Workgroup Join & Name Helpers
// ============================================================================

__declspec(dllexport) uint32_t NetGetJoinInformation(
    const wchar_t* /*lpServer*/,
    wchar_t** lpNameBuffer,
    uint32_t* bufferType
) noexcept {
    if (!lpNameBuffer || !bufferType) return ERR_INVALID_PARAM;
    void* raw = nullptr;
    uint32_t st = NetApiBufferAllocate(32u, &raw);
    if (st != 0u) return st;
    auto* cur = static_cast<uint8_t*>(raw);
    *lpNameBuffer = PackAsciiAsWide(cur, "WORKGROUP");
    *bufferType   = 2u; // NetSetupWorkgroupName
    return micant::abi::MICA_NERR_SUCCESS;
}

__declspec(dllexport) uint32_t NetGetDCName(
    const wchar_t* /*servername*/,
    const wchar_t* /*domainname*/,
    uint8_t** bufptr
) noexcept {
    if (bufptr) *bufptr = nullptr;
    return 2453u; // NERR_DCNotFound (standalone sovereign workstation)
}

__declspec(dllexport) uint32_t NetValidateName(
    const wchar_t* /*lpServer*/,
    const wchar_t* lpName,
    const wchar_t* /*lpAccount*/,
    const wchar_t* /*lpPassword*/,
    uint32_t /*nameType*/
) noexcept {
    if (!lpName || lpName[0] == L'\0') return ERR_INVALID_PARAM;
    return micant::abi::MICA_NERR_SUCCESS;
}

} // extern "C"
