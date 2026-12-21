/**
 * @file shlwapi.cpp
 * @brief Sovereign Shell Lightweight Utility DLL (shlwapi.dll) for MicaNT System32 (Milestone 54 + 71).
 *
 * Authentic dynamic DllMain lifecycle DLL (DLL_PROCESS_ATTACH / DLL_PROCESS_DETACH)
 * + full clean-room Windows Path, String & URL utility APIs backed by live NTFS/Ext4
 * GetFileAttributesW via kernel32.dll IAT. Freestanding ISO C++23. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cm_ldr.hpp"

extern "C" {
__declspec(dllimport) uint32_t GetFileAttributesW(const wchar_t* lpFileName) noexcept;
}

namespace {

static constexpr uint32_t SHLW_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu;
static constexpr uint32_t SHLW_FILE_ATTR_DIRECTORY     = 0x00000010u;
static constexpr size_t   SHLW_MAX_PATH                = 260u;

micant::abi::MicaDllMainStats g_shlwStats{
    0x53483534u, // 'SH54'
    0u,
    0u,
    0xFFFFFFFFu,
    0ULL
};

volatile uint32_t* g_detachObserverPtr = nullptr;

static inline wchar_t lowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
}
static inline char lowerA(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}
static inline bool isSlashW(wchar_t c) noexcept { return c == L'\\' || c == L'/'; }
static inline bool isSlashA(char c) noexcept    { return c == '\\' || c == '/'; }

static size_t wlen(const wchar_t* s) noexcept {
    size_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}
static size_t alen(const char* s) noexcept {
    size_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}
static void a2w(const char* src, wchar_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = static_cast<wchar_t>(static_cast<unsigned char>(src[i]));
            ++i;
        }
    }
    dst[i] = 0;
}
static void w2a(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = static_cast<char>(src[i] & 0xFFu);
            ++i;
        }
    }
    dst[i] = '\0';
}

static bool matchOneSpecW(const wchar_t* s, const wchar_t* pat, size_t patLen) noexcept {
    size_t si = 0u, pi = 0u;
    size_t starIdx = static_cast<size_t>(-1);
    size_t matchIdx = 0u;
    while (s[si] != 0) {
        if (pi < patLen && (pat[pi] == L'?' || lowerW(pat[pi]) == lowerW(s[si]))) {
            ++si; ++pi;
        } else if (pi < patLen && pat[pi] == L'*') {
            starIdx = pi++;
            matchIdx = si;
        } else if (starIdx != static_cast<size_t>(-1)) {
            pi = starIdx + 1u;
            si = ++matchIdx;
        } else {
            return false;
        }
    }
    while (pi < patLen && pat[pi] == L'*') ++pi;
    return pi == patLen;
}

static bool isDriveRootPrefixW(const wchar_t* p) noexcept {
    return p && ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) && p[1] == L':';
}

static bool isHexDigitW(wchar_t c, uint8_t& val) noexcept {
    if (c >= L'0' && c <= L'9') { val = static_cast<uint8_t>(c - L'0'); return true; }
    if (c >= L'A' && c <= L'F') { val = static_cast<uint8_t>(10 + (c - L'A')); return true; }
    if (c >= L'a' && c <= L'f') { val = static_cast<uint8_t>(10 + (c - L'a')); return true; }
    return false;
}

} // namespace

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

bool DllMain(void* hInst, uint32_t fdwReason, void* /*lpReserved*/) noexcept {
    g_shlwStats.lastReason     = fdwReason;
    g_shlwStats.lastModuleBase = reinterpret_cast<uint64_t>(hInst);
    if (fdwReason == micant::abi::MICA_DLL_PROCESS_ATTACH) {
        g_shlwStats.attachCount++;
    } else if (fdwReason == micant::abi::MICA_DLL_PROCESS_DETACH) {
        g_shlwStats.detachCount++;
        if (g_detachObserverPtr) {
            *g_detachObserverPtr = *g_detachObserverPtr + 1u;
        }
    }
    return true;
}

__declspec(dllexport) void ShlwapiGetDllMainStats(micant::abi::MicaDllMainStats* outStats) noexcept {
    if (!outStats) return;
    *outStats = g_shlwStats;
}

__declspec(dllexport) void ShlwapiSetDetachObserver(volatile uint32_t* pCounter) noexcept {
    g_detachObserverPtr = pCounter;
}

__declspec(dllexport) int32_t PathFileExistsW(const wchar_t* pszPath) noexcept {
    if (!pszPath || pszPath[0] == 0) return 0;
    return (GetFileAttributesW(pszPath) != SHLW_INVALID_FILE_ATTRIBUTES) ? 1 : 0;
}

__declspec(dllexport) int32_t PathFileExistsA(const char* pszPath) noexcept {
    if (!pszPath || pszPath[0] == '\0') return 0;
    wchar_t w[SHLW_MAX_PATH]{};
    a2w(pszPath, w, SHLW_MAX_PATH);
    return PathFileExistsW(w);
}

__declspec(dllexport) int32_t PathIsDirectoryW(const wchar_t* pszPath) noexcept {
    if (!pszPath || pszPath[0] == 0) return 0;
    uint32_t attr = GetFileAttributesW(pszPath);
    return (attr != SHLW_INVALID_FILE_ATTRIBUTES && (attr & SHLW_FILE_ATTR_DIRECTORY) != 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t PathIsDirectoryA(const char* pszPath) noexcept {
    if (!pszPath || pszPath[0] == '\0') return 0;
    wchar_t w[SHLW_MAX_PATH]{};
    a2w(pszPath, w, SHLW_MAX_PATH);
    return PathIsDirectoryW(w);
}

__declspec(dllexport) int32_t PathIsRelativeW(const wchar_t* pszPath) noexcept {
    if (!pszPath || pszPath[0] == 0) return 1;
    if (isSlashW(pszPath[0])) return 0;
    if (isDriveRootPrefixW(pszPath)) return 0;
    return 1;
}

__declspec(dllexport) int32_t PathIsRelativeA(const char* pszPath) noexcept {
    if (!pszPath || pszPath[0] == '\0') return 1;
    wchar_t w[SHLW_MAX_PATH]{};
    a2w(pszPath, w, SHLW_MAX_PATH);
    return PathIsRelativeW(w);
}

__declspec(dllexport) int32_t PathIsRootW(const wchar_t* pszPath) noexcept {
    if (!pszPath || pszPath[0] == 0) return 0;
    if (isSlashW(pszPath[0]) && pszPath[1] == 0) return 1;
    if (isDriveRootPrefixW(pszPath) && isSlashW(pszPath[2]) && pszPath[3] == 0) return 1;
    return 0;
}

__declspec(dllexport) int32_t PathIsRootA(const char* pszPath) noexcept {
    if (!pszPath || pszPath[0] == '\0') return 0;
    wchar_t w[SHLW_MAX_PATH]{};
    a2w(pszPath, w, SHLW_MAX_PATH);
    return PathIsRootW(w);
}

__declspec(dllexport) wchar_t* PathFindFileNameW(const wchar_t* path) noexcept {
    if (!path) return nullptr;
    const wchar_t* last = path;
    for (const wchar_t* p = path; *p; ++p) {
        if (isSlashW(*p) && p[1] != 0) last = p + 1;
    }
    return const_cast<wchar_t*>(last);
}

__declspec(dllexport) char* PathFindFileNameA(const char* path) noexcept {
    if (!path) return nullptr;
    const char* last = path;
    for (const char* p = path; *p; ++p) {
        if (isSlashA(*p) && p[1] != '\0') last = p + 1;
    }
    return const_cast<char*>(last);
}

__declspec(dllexport) wchar_t* PathFindExtensionW(const wchar_t* path) noexcept {
    if (!path) return nullptr;
    const wchar_t* dot = nullptr;
    const wchar_t* p = path;
    while (*p) {
        if (*p == L'.') dot = p;
        else if (isSlashW(*p)) dot = nullptr;
        ++p;
    }
    return const_cast<wchar_t*>(dot ? dot : p);
}

__declspec(dllexport) char* PathFindExtensionA(const char* path) noexcept {
    if (!path) return nullptr;
    const char* dot = nullptr;
    const char* p = path;
    while (*p) {
        if (*p == '.') dot = p;
        else if (isSlashA(*p)) dot = nullptr;
        ++p;
    }
    return const_cast<char*>(dot ? dot : p);
}

__declspec(dllexport) int32_t PathCanonicalizeW(wchar_t* pszBuf, const wchar_t* pszPath) noexcept {
    if (!pszBuf || !pszPath) return 0;
    wchar_t prefix[8]{};
    size_t prefLen = 0u;
    const wchar_t* s = pszPath;
    bool rooted = false;

    if (isDriveRootPrefixW(s)) {
        prefix[prefLen++] = s[0];
        prefix[prefLen++] = L':';
        s += 2;
        if (isSlashW(*s)) {
            prefix[prefLen++] = L'\\';
            rooted = true;
            while (isSlashW(*s)) ++s;
        }
    } else if (isSlashW(s[0]) && isSlashW(s[1])) {
        prefix[prefLen++] = L'\\';
        prefix[prefLen++] = L'\\';
        rooted = true;
        s += 2;
    } else if (isSlashW(s[0])) {
        prefix[prefLen++] = L'\\';
        rooted = true;
        while (isSlashW(*s)) ++s;
    }

    struct Seg { const wchar_t* ptr; size_t len; };
    Seg segs[64]{};
    size_t segCnt = 0u;
    while (*s != 0) {
        while (isSlashW(*s)) ++s;
        if (*s == 0) break;
        const wchar_t* start = s;
        while (*s != 0 && !isSlashW(*s)) ++s;
        size_t slen = static_cast<size_t>(s - start);
        if (slen == 1u && start[0] == L'.') {
            continue;
        }
        if (slen == 2u && start[0] == L'.' && start[1] == L'.') {
            if (segCnt > 0u && !(segs[segCnt - 1u].len == 2u && segs[segCnt - 1u].ptr[0] == L'.' && segs[segCnt - 1u].ptr[1] == L'.')) {
                --segCnt;
            } else if (!rooted && segCnt < 64u) {
                segs[segCnt++] = { start, slen };
            }
            continue;
        }
        if (segCnt < 64u) segs[segCnt++] = { start, slen };
    }

    wchar_t out[SHLW_MAX_PATH]{};
    size_t pos = 0u;
    for (size_t i = 0u; i < prefLen && pos + 1u < SHLW_MAX_PATH; ++i) out[pos++] = prefix[i];
    for (size_t i = 0u; i < segCnt; ++i) {
        if (i > 0u && pos + 1u < SHLW_MAX_PATH) out[pos++] = L'\\';
        for (size_t k = 0u; k < segs[i].len && pos + 1u < SHLW_MAX_PATH; ++k) {
            out[pos++] = segs[i].ptr[k];
        }
    }
    if (pos == 0u) out[pos++] = L'\\';
    out[pos] = 0;
    for (size_t i = 0u; i <= pos; ++i) pszBuf[i] = out[i];
    return 1;
}

__declspec(dllexport) int32_t PathCanonicalizeA(char* pszBuf, const char* pszPath) noexcept {
    if (!pszBuf || !pszPath) return 0;
    wchar_t inW[SHLW_MAX_PATH]{}, outW[SHLW_MAX_PATH]{};
    a2w(pszPath, inW, SHLW_MAX_PATH);
    if (!PathCanonicalizeW(outW, inW)) return 0;
    w2a(outW, pszBuf, SHLW_MAX_PATH);
    return 1;
}

__declspec(dllexport) wchar_t* PathCombineW(wchar_t* pszDest, const wchar_t* pszDir, const wchar_t* pszFile) noexcept {
    if (!pszDest) return nullptr;
    if ((!pszDir || !pszDir[0]) && (!pszFile || !pszFile[0])) {
        pszDest[0] = 0;
        return nullptr;
    }
    wchar_t tmp[SHLW_MAX_PATH]{};
    size_t pos = 0u;
    if (pszFile && !PathIsRelativeW(pszFile)) {
        if (isSlashW(pszFile[0]) && !isSlashW(pszFile[1]) && pszDir && isDriveRootPrefixW(pszDir)) {
            tmp[pos++] = pszDir[0];
            tmp[pos++] = L':';
        }
        for (size_t i = 0u; pszFile[i] && pos + 1u < SHLW_MAX_PATH; ++i) tmp[pos++] = pszFile[i];
    } else {
        if (pszDir) {
            for (size_t i = 0u; pszDir[i] && pos + 1u < SHLW_MAX_PATH; ++i) tmp[pos++] = pszDir[i];
        }
        if (pszFile && pszFile[0]) {
            if (pos > 0u && !isSlashW(tmp[pos - 1u]) && pos + 1u < SHLW_MAX_PATH) tmp[pos++] = L'\\';
            for (size_t i = 0u; pszFile[i] && pos + 1u < SHLW_MAX_PATH; ++i) tmp[pos++] = pszFile[i];
        }
    }
    tmp[pos] = 0;
    if (!PathCanonicalizeW(pszDest, tmp)) return nullptr;
    return pszDest;
}

__declspec(dllexport) char* PathCombineA(char* pszDest, const char* pszDir, const char* pszFile) noexcept {
    if (!pszDest) return nullptr;
    wchar_t dW[SHLW_MAX_PATH]{}, fW[SHLW_MAX_PATH]{}, outW[SHLW_MAX_PATH]{};
    if (pszDir)  a2w(pszDir, dW, SHLW_MAX_PATH);
    if (pszFile) a2w(pszFile, fW, SHLW_MAX_PATH);
    if (!PathCombineW(outW, pszDir ? dW : nullptr, pszFile ? fW : nullptr)) {
        pszDest[0] = '\0';
        return nullptr;
    }
    w2a(outW, pszDest, SHLW_MAX_PATH);
    return pszDest;
}

__declspec(dllexport) int32_t PathAppendW(wchar_t* pszPath, const wchar_t* pszMore) noexcept {
    if (!pszPath || !pszMore) return 0;
    const wchar_t* more = pszMore;
    while (isSlashW(*more)) ++more;
    wchar_t out[SHLW_MAX_PATH]{};
    if (!PathCombineW(out, pszPath, more)) return 0;
    size_t n = wlen(out);
    for (size_t i = 0u; i <= n; ++i) pszPath[i] = out[i];
    return 1;
}

__declspec(dllexport) int32_t PathAppendA(char* pszPath, const char* pszMore) noexcept {
    if (!pszPath || !pszMore) return 0;
    wchar_t pW[SHLW_MAX_PATH]{}, mW[SHLW_MAX_PATH]{};
    a2w(pszPath, pW, SHLW_MAX_PATH);
    a2w(pszMore, mW, SHLW_MAX_PATH);
    if (!PathAppendW(pW, mW)) return 0;
    w2a(pW, pszPath, SHLW_MAX_PATH);
    return 1;
}

__declspec(dllexport) int32_t PathRemoveFileSpecW(wchar_t* pszPath) noexcept {
    if (!pszPath || !pszPath[0]) return 0;
    size_t n = wlen(pszPath);
    if (PathIsRootW(pszPath)) return 0;
    while (n > 0u && isSlashW(pszPath[n - 1u])) --n;
    size_t cut = n;
    while (cut > 0u && !isSlashW(pszPath[cut - 1u])) --cut;
    if (cut == 0u) {
        if (pszPath[0] == 0) return 0;
        pszPath[0] = 0;
        return 1;
    }
    if (cut == 3u && isDriveRootPrefixW(pszPath)) {
        pszPath[3] = 0;
    } else if (cut == 1u && isSlashW(pszPath[0])) {
        pszPath[1] = 0;
    } else {
        pszPath[cut - 1u] = 0;
    }
    return 1;
}

__declspec(dllexport) int32_t PathRemoveFileSpecA(char* pszPath) noexcept {
    if (!pszPath || !pszPath[0]) return 0;
    wchar_t w[SHLW_MAX_PATH]{};
    a2w(pszPath, w, SHLW_MAX_PATH);
    int32_t r = PathRemoveFileSpecW(w);
    if (r) w2a(w, pszPath, SHLW_MAX_PATH);
    return r;
}

__declspec(dllexport) void PathStripPathW(wchar_t* pszPath) noexcept {
    if (!pszPath) return;
    wchar_t* fn = PathFindFileNameW(pszPath);
    if (fn && fn != pszPath) {
        size_t i = 0u;
        while (fn[i]) { pszPath[i] = fn[i]; ++i; }
        pszPath[i] = 0;
    }
}

__declspec(dllexport) void PathStripPathA(char* pszPath) noexcept {
    if (!pszPath) return;
    char* fn = PathFindFileNameA(pszPath);
    if (fn && fn != pszPath) {
        size_t i = 0u;
        while (fn[i]) { pszPath[i] = fn[i]; ++i; }
        pszPath[i] = '\0';
    }
}

__declspec(dllexport) void PathRemoveExtensionW(wchar_t* pszPath) noexcept {
    if (!pszPath) return;
    wchar_t* ext = PathFindExtensionW(pszPath);
    if (ext && *ext == L'.') *ext = 0;
}

__declspec(dllexport) void PathRemoveExtensionA(char* pszPath) noexcept {
    if (!pszPath) return;
    char* ext = PathFindExtensionA(pszPath);
    if (ext && *ext == '.') *ext = '\0';
}

__declspec(dllexport) int32_t PathRenameExtensionW(wchar_t* pszPath, const wchar_t* pszExt) noexcept {
    if (!pszPath || !pszExt) return 0;
    wchar_t* ext = PathFindExtensionW(pszPath);
    if (!ext) return 0;
    size_t baseLen = static_cast<size_t>(ext - pszPath);
    size_t extLen  = wlen(pszExt);
    if (baseLen + extLen + 1u > SHLW_MAX_PATH) return 0;
    for (size_t i = 0u; i <= extLen; ++i) ext[i] = pszExt[i];
    return 1;
}

__declspec(dllexport) int32_t PathRenameExtensionA(char* pszPath, const char* pszExt) noexcept {
    if (!pszPath || !pszExt) return 0;
    char* ext = PathFindExtensionA(pszPath);
    if (!ext) return 0;
    size_t baseLen = static_cast<size_t>(ext - pszPath);
    size_t extLen  = alen(pszExt);
    if (baseLen + extLen + 1u > SHLW_MAX_PATH) return 0;
    for (size_t i = 0u; i <= extLen; ++i) ext[i] = pszExt[i];
    return 1;
}

__declspec(dllexport) wchar_t* PathAddBackslashW(wchar_t* pszPath) noexcept {
    if (!pszPath) return nullptr;
    size_t n = wlen(pszPath);
    if (n > 0u && !isSlashW(pszPath[n - 1u])) {
        if (n + 2u > SHLW_MAX_PATH) return nullptr;
        pszPath[n++] = L'\\';
        pszPath[n] = 0;
    }
    return pszPath + n;
}

__declspec(dllexport) char* PathAddBackslashA(char* pszPath) noexcept {
    if (!pszPath) return nullptr;
    size_t n = alen(pszPath);
    if (n > 0u && !isSlashA(pszPath[n - 1u])) {
        if (n + 2u > SHLW_MAX_PATH) return nullptr;
        pszPath[n++] = '\\';
        pszPath[n] = '\0';
    }
    return pszPath + n;
}

__declspec(dllexport) wchar_t* PathRemoveBackslashW(wchar_t* pszPath) noexcept {
    if (!pszPath) return nullptr;
    size_t n = wlen(pszPath);
    if (n > 0u && isSlashW(pszPath[n - 1u]) && !PathIsRootW(pszPath)) {
        pszPath[--n] = 0;
    }
    return pszPath + n;
}

__declspec(dllexport) char* PathRemoveBackslashA(char* pszPath) noexcept {
    if (!pszPath) return nullptr;
    size_t n = alen(pszPath);
    if (n > 0u && isSlashA(pszPath[n - 1u]) && !PathIsRootA(pszPath)) {
        pszPath[--n] = '\0';
    }
    return pszPath + n;
}

__declspec(dllexport) int32_t PathMatchSpecW(const wchar_t* pszFile, const wchar_t* pszSpec) noexcept {
    if (!pszFile || !pszSpec) return 0;
    const wchar_t* p = pszSpec;
    while (*p != 0) {
        while (*p == L';' || *p == L' ') ++p;
        if (*p == 0) break;
        const wchar_t* start = p;
        while (*p != 0 && *p != L';') ++p;
        const wchar_t* end = p;
        while (end > start && end[-1] == L' ') --end;
        if (matchOneSpecW(pszFile, start, static_cast<size_t>(end - start))) return 1;
    }
    return 0;
}

__declspec(dllexport) int32_t PathMatchSpecA(const char* pszFile, const char* pszSpec) noexcept {
    if (!pszFile || !pszSpec) return 0;
    wchar_t fW[SHLW_MAX_PATH]{}, sW[SHLW_MAX_PATH]{};
    a2w(pszFile, fW, SHLW_MAX_PATH);
    a2w(pszSpec, sW, SHLW_MAX_PATH);
    return PathMatchSpecW(fW, sW);
}

__declspec(dllexport) int32_t StrCmpIW(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        int32_t d = static_cast<int32_t>(lowerW(*a++)) - static_cast<int32_t>(lowerW(*b++));
        if (d != 0) return d;
    }
    return static_cast<int32_t>(lowerW(*a)) - static_cast<int32_t>(lowerW(*b));
}

__declspec(dllexport) int32_t StrCmpIA(const char* a, const char* b) noexcept {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        int32_t d = static_cast<int32_t>(lowerA(*a++)) - static_cast<int32_t>(lowerA(*b++));
        if (d != 0) return d;
    }
    return static_cast<int32_t>(lowerA(*a)) - static_cast<int32_t>(lowerA(*b));
}

__declspec(dllexport) int32_t StrCmpNIW(const wchar_t* a, const wchar_t* b, int32_t nChar) noexcept {
    if (nChar <= 0) return 0;
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    for (int32_t i = 0; i < nChar; ++i) {
        int32_t d = static_cast<int32_t>(lowerW(a[i])) - static_cast<int32_t>(lowerW(b[i]));
        if (d != 0 || a[i] == 0) return d;
    }
    return 0;
}

__declspec(dllexport) wchar_t* StrStrIW(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle || !needle[0]) return nullptr;
    size_t nLen = wlen(needle);
    for (const wchar_t* p = hay; *p; ++p) {
        if (StrCmpNIW(p, needle, static_cast<int32_t>(nLen)) == 0) return const_cast<wchar_t*>(p);
    }
    return nullptr;
}

__declspec(dllexport) char* StrStrIA(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !needle[0]) return nullptr;
    size_t nLen = alen(needle);
    for (const char* p = hay; *p; ++p) {
        bool ok = true;
        for (size_t i = 0u; i < nLen; ++i) {
            if (p[i] == '\0' || lowerA(p[i]) != lowerA(needle[i])) { ok = false; break; }
        }
        if (ok) return const_cast<char*>(p);
    }
    return nullptr;
}

__declspec(dllexport) int32_t UrlEscapeW(const wchar_t* pszUrl, wchar_t* pszEscaped, uint32_t* pcchEscaped, uint32_t /*dwFlags*/) noexcept {
    if (!pszUrl || !pszEscaped || !pcchEscaped || *pcchEscaped == 0u) return static_cast<int32_t>(0x80070057u);
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    uint32_t cap = *pcchEscaped;
    uint32_t out = 0u;
    for (size_t i = 0u; pszUrl[i]; ++i) {
        wchar_t c = pszUrl[i];
        bool unreserved = ((c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') ||
                           (c >= L'0' && c <= L'9') || c == L'-' || c == L'_' || c == L'.' ||
                           c == L'~' || c == L':' || c == L'/' || c == L'?' || c == L'&' || c == L'=');
        if (unreserved) {
            if (out + 1u >= cap) return static_cast<int32_t>(0x80004005u);
            pszEscaped[out++] = c;
        } else {
            if (out + 3u >= cap) return static_cast<int32_t>(0x80004005u);
            uint8_t b = static_cast<uint8_t>(c & 0xFFu);
            pszEscaped[out++] = L'%';
            pszEscaped[out++] = kHex[b >> 4];
            pszEscaped[out++] = kHex[b & 0xFu];
        }
    }
    pszEscaped[out] = 0;
    *pcchEscaped = out;
    return 0; // S_OK
}

__declspec(dllexport) int32_t UrlUnescapeW(wchar_t* pszUrl, wchar_t* pszUnescaped, uint32_t* pcchUnescaped, uint32_t dwFlags) noexcept {
    if (!pszUrl) return static_cast<int32_t>(0x80070057u);
    bool inPlace = ((dwFlags & 0x00100000u /*URL_UNESCAPE_INPLACE*/) != 0u) || !pszUnescaped;
    wchar_t* dst = inPlace ? pszUrl : pszUnescaped;
    uint32_t cap = (!inPlace && pcchUnescaped) ? *pcchUnescaped : static_cast<uint32_t>(SHLW_MAX_PATH);
    uint32_t out = 0u;
    for (size_t i = 0u; pszUrl[i]; ++i) {
        wchar_t c = pszUrl[i];
        uint8_t hi = 0u, lo = 0u;
        if (c == L'%' && isHexDigitW(pszUrl[i + 1u], hi) && isHexDigitW(pszUrl[i + 2u], lo)) {
            if (out + 1u >= cap) return static_cast<int32_t>(0x80004005u);
            dst[out++] = static_cast<wchar_t>((hi << 4) | lo);
            i += 2u;
        } else {
            if (out + 1u >= cap) return static_cast<int32_t>(0x80004005u);
            dst[out++] = c;
        }
    }
    dst[out] = 0;
    if (pcchUnescaped) *pcchUnescaped = out;
    return 0; // S_OK
}

} // extern "C"
