/**
 * @file userenv.cpp
 * @brief Sovereign Windows User Profile & Environment DLL (userenv.dll) for MicaNT System32 (Milestone 71).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through kernel32.dll & advapi32.dll IAT!
 *
 * Implements authentic Win64 User Profile & Environment APIs:
 *   - GetUserProfileDirectoryW / A, GetAllUsersProfileDirectoryW / A,
 *     GetDefaultUserProfileDirectoryW / A, GetProfilesDirectoryW / A, GetProfileType
 *   - CreateEnvironmentBlock / DestroyEnvironmentBlock (merges system/profile defaults +
 *     live Registry HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment +
 *     optional inherited caller environment block)
 *   - ExpandEnvironmentStringsForUserW / A
 *   - LoadUserProfileW / UnloadUserProfile
 */

#include <cstdint>
#include <cstddef>

extern "C" {

__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;
__declspec(dllimport) wchar_t* GetEnvironmentStringsW() noexcept;
__declspec(dllimport) int32_t  FreeEnvironmentStringsW(wchar_t* lpszBlock) noexcept;
__declspec(dllimport) int32_t  GetComputerNameW(wchar_t* lpBuffer, uint32_t* nSize) noexcept;
__declspec(dllimport) int32_t  GetUserNameW(wchar_t* lpBuffer, uint32_t* pcbBuffer) noexcept;
__declspec(dllimport) int32_t  RegOpenKeyExW(void* hKey, const wchar_t* lpSubKey, uint32_t ulOptions, uint32_t samDesired, void** phkResult) noexcept;
__declspec(dllimport) int32_t  RegEnumValueW(void* hKey, uint32_t dwIndex, wchar_t* lpValueName, uint32_t* lpcchValueName, uint32_t* lpReserved, uint32_t* lpType, uint8_t* lpData, uint32_t* lpcbData) noexcept;
__declspec(dllimport) int32_t  RegCloseKey(void* hKey) noexcept;

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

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

namespace {

static constexpr uint32_t UENV_ERR_INVALID_HANDLE      = 6u;
static constexpr uint32_t UENV_ERR_NOT_ENOUGH_MEMORY   = 8u;
static constexpr uint32_t UENV_ERR_INVALID_PARAM       = 87u;
static constexpr uint32_t UENV_ERR_INSUFFICIENT_BUFFER = 122u;

static inline wchar_t uenvLowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
}

static size_t uenvWcsLen(const wchar_t* s) noexcept {
    size_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}

static bool uenvEqIgnoreCaseW(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (uenvLowerW(*a++) != uenvLowerW(*b++)) return false;
    }
    return *a == 0 && *b == 0;
}

static int32_t uenvCopyDirW(const wchar_t* src, wchar_t* dst, uint32_t* lpcchSize) noexcept {
    if (!lpcchSize) { SetLastError(UENV_ERR_INVALID_PARAM); return 0; }
    uint32_t need = static_cast<uint32_t>(uenvWcsLen(src) + 1u);
    if (!dst || *lpcchSize < need) {
        *lpcchSize = need;
        SetLastError(UENV_ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (uint32_t i = 0u; i < need; ++i) dst[i] = src[i];
    *lpcchSize = need;
    SetLastError(0u);
    return 1;
}

static int32_t uenvCopyDirA(const wchar_t* src, char* dst, uint32_t* lpcchSize) noexcept {
    if (!lpcchSize) { SetLastError(UENV_ERR_INVALID_PARAM); return 0; }
    uint32_t need = static_cast<uint32_t>(uenvWcsLen(src) + 1u);
    if (!dst || *lpcchSize < need) {
        *lpcchSize = need;
        SetLastError(UENV_ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (uint32_t i = 0u; i < need; ++i) dst[i] = static_cast<char>(src[i] & 0xFFu);
    *lpcchSize = need;
    SetLastError(0u);
    return 1;
}

struct UenvKv {
    bool    inUse;
    wchar_t name[48];
    wchar_t val[160];
};

static void uenvSetKv(UenvKv* tbl, size_t cap, const wchar_t* name, const wchar_t* val) noexcept {
    if (!name || !name[0] || !val) return;
    size_t freeIdx = cap;
    for (size_t i = 0u; i < cap; ++i) {
        if (tbl[i].inUse && uenvEqIgnoreCaseW(tbl[i].name, name)) {
            size_t vi = 0u;
            while (val[vi] && vi + 1u < 160u) { tbl[i].val[vi] = val[vi]; ++vi; }
            tbl[i].val[vi] = 0;
            return;
        }
        if (!tbl[i].inUse && freeIdx == cap) freeIdx = i;
    }
    if (freeIdx < cap) {
        tbl[freeIdx].inUse = true;
        size_t ni = 0u;
        while (name[ni] && ni + 1u < 48u) { tbl[freeIdx].name[ni] = name[ni]; ++ni; }
        tbl[freeIdx].name[ni] = 0;
        size_t vi = 0u;
        while (val[vi] && vi + 1u < 160u) { tbl[freeIdx].val[vi] = val[vi]; ++vi; }
        tbl[freeIdx].val[vi] = 0;
    }
}

static const wchar_t* uenvFindInBlockW(const wchar_t* envBlk, const wchar_t* name, size_t nameLen) noexcept {
    if (!envBlk || !name || nameLen == 0u) return nullptr;
    const wchar_t* p = envBlk;
    while (*p != 0) {
        const wchar_t* eq = p;
        while (*eq != 0 && *eq != L'=') ++eq;
        if (*eq == L'=') {
            size_t kLen = static_cast<size_t>(eq - p);
            if (kLen == nameLen) {
                bool eqOk = true;
                for (size_t i = 0u; i < nameLen; ++i) {
                    if (uenvLowerW(p[i]) != uenvLowerW(name[i])) { eqOk = false; break; }
                }
                if (eqOk) return eq + 1;
            }
        }
        while (*p != 0) ++p;
        ++p;
    }
    return nullptr;
}

} // namespace

__declspec(dllexport) int32_t GetUserProfileDirectoryW(void* hToken, wchar_t* lpProfileDir, uint32_t* lpcchSize) noexcept {
    if (!hToken) { SetLastError(UENV_ERR_INVALID_HANDLE); return 0; }
    return uenvCopyDirW(L"C:\\Users\\Administrator", lpProfileDir, lpcchSize);
}

__declspec(dllexport) int32_t GetUserProfileDirectoryA(void* hToken, char* lpProfileDir, uint32_t* lpcchSize) noexcept {
    if (!hToken) { SetLastError(UENV_ERR_INVALID_HANDLE); return 0; }
    return uenvCopyDirA(L"C:\\Users\\Administrator", lpProfileDir, lpcchSize);
}

__declspec(dllexport) int32_t GetAllUsersProfileDirectoryW(wchar_t* lpProfileDir, uint32_t* lpcchSize) noexcept {
    return uenvCopyDirW(L"C:\\ProgramData", lpProfileDir, lpcchSize);
}

__declspec(dllexport) int32_t GetAllUsersProfileDirectoryA(char* lpProfileDir, uint32_t* lpcchSize) noexcept {
    return uenvCopyDirA(L"C:\\ProgramData", lpProfileDir, lpcchSize);
}

__declspec(dllexport) int32_t GetDefaultUserProfileDirectoryW(wchar_t* lpProfileDir, uint32_t* lpcchSize) noexcept {
    return uenvCopyDirW(L"C:\\Users\\Default", lpProfileDir, lpcchSize);
}

__declspec(dllexport) int32_t GetDefaultUserProfileDirectoryA(char* lpProfileDir, uint32_t* lpcchSize) noexcept {
    return uenvCopyDirA(L"C:\\Users\\Default", lpProfileDir, lpcchSize);
}

__declspec(dllexport) int32_t GetProfilesDirectoryW(wchar_t* lpProfilesDir, uint32_t* lpcchSize) noexcept {
    return uenvCopyDirW(L"C:\\Users", lpProfilesDir, lpcchSize);
}

__declspec(dllexport) int32_t GetProfilesDirectoryA(char* lpProfilesDir, uint32_t* lpcchSize) noexcept {
    return uenvCopyDirA(L"C:\\Users", lpProfilesDir, lpcchSize);
}

__declspec(dllexport) int32_t GetProfileType(uint32_t* dwFlags) noexcept {
    if (!dwFlags) { SetLastError(UENV_ERR_INVALID_PARAM); return 0; }
    *dwFlags = 0u; // PT_LOCAL (0)
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CreateEnvironmentBlock(void** lpEnvironment, void* /*hToken*/, int32_t bInherit) noexcept {
    if (!lpEnvironment) { SetLastError(UENV_ERR_INVALID_PARAM); return 0; }
    *lpEnvironment = nullptr;

    void* hHeap = GetProcessHeap();
    constexpr size_t kCap = 48u;
    auto* tbl = static_cast<UenvKv*>(HeapAlloc(hHeap, 0x08u, kCap * sizeof(UenvKv)));
    if (!tbl) { SetLastError(UENV_ERR_NOT_ENOUGH_MEMORY); return 0; }

    wchar_t compName[64] = L"MicaNT";
    uint32_t compLen = 64u;
    if (!GetComputerNameW(compName, &compLen) || compLen == 0u) {
        const wchar_t* d = L"MicaNT";
        for (size_t i = 0u; i <= 6u; ++i) compName[i] = d[i];
    }
    wchar_t userName[64] = L"SYSTEM";
    uint32_t userLen = 64u;
    if (!GetUserNameW(userName, &userLen) || userLen == 0u) {
        const wchar_t* d = L"SYSTEM";
        for (size_t i = 0u; i <= 6u; ++i) userName[i] = d[i];
    }

    uenvSetKv(tbl, kCap, L"ALLUSERSPROFILE",        L"C:\\ProgramData");
    uenvSetKv(tbl, kCap, L"APPDATA",                L"C:\\Users\\Administrator\\AppData\\Roaming");
    uenvSetKv(tbl, kCap, L"COMPUTERNAME",           compName);
    uenvSetKv(tbl, kCap, L"COMSPEC",                L"C:\\Windows\\System32\\cmd.exe");
    uenvSetKv(tbl, kCap, L"HOMEDRIVE",              L"C:");
    uenvSetKv(tbl, kCap, L"HOMEPATH",               L"\\Users\\Administrator");
    uenvSetKv(tbl, kCap, L"LOCALAPPDATA",           L"C:\\Users\\Administrator\\AppData\\Local");
    uenvSetKv(tbl, kCap, L"OS",                     L"MicaNT");
    uenvSetKv(tbl, kCap, L"PATH",                   L"C:\\Windows\\System32;C:\\Windows;C:\\MicaNT");
    uenvSetKv(tbl, kCap, L"PATHEXT",                L".COM;.EXE;.BAT;.CMD");
    uenvSetKv(tbl, kCap, L"PROCESSOR_ARCHITECTURE", L"AMD64");
    uenvSetKv(tbl, kCap, L"PROGRAMDATA",            L"C:\\ProgramData");
    uenvSetKv(tbl, kCap, L"PROGRAMFILES",           L"C:\\Program Files");
    uenvSetKv(tbl, kCap, L"SYSTEMDRIVE",            L"C:");
    uenvSetKv(tbl, kCap, L"SYSTEMROOT",             L"C:\\Windows");
    uenvSetKv(tbl, kCap, L"TEMP",                   L"C:\\Windows\\Temp");
    uenvSetKv(tbl, kCap, L"TMP",                    L"C:\\Windows\\Temp");
    uenvSetKv(tbl, kCap, L"USERDOMAIN",             L"MICANT");
    uenvSetKv(tbl, kCap, L"USERNAME",               userName);
    uenvSetKv(tbl, kCap, L"USERPROFILE",            L"C:\\Users\\Administrator");
    uenvSetKv(tbl, kCap, L"WINDIR",                 L"C:\\Windows");

    // Merge any live Registry HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment entries
    void* hEnvKey = nullptr;
    if (RegOpenKeyExW(reinterpret_cast<void*>(0x80000002ULL),
                      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                      0u, 0x20019u, &hEnvKey) == 0 && hEnvKey) {
        for (uint32_t idx = 0u; idx < 16u; ++idx) {
            wchar_t vn[48]{};
            uint32_t vnLen = 48u;
            uint32_t vType = 0u;
            wchar_t vd[160]{};
            uint32_t vdBytes = sizeof(vd);
            if (RegEnumValueW(hEnvKey, idx, vn, &vnLen, nullptr, &vType,
                              reinterpret_cast<uint8_t*>(vd), &vdBytes) != 0) {
                break;
            }
            if ((vType == 1u || vType == 2u) && vn[0]) {
                vd[159] = 0;
                uenvSetKv(tbl, kCap, vn, vd);
            }
        }
        RegCloseKey(hEnvKey);
    }

    // Optionally merge caller's live process environment
    if (bInherit != 0) {
        wchar_t* curEnv = GetEnvironmentStringsW();
        if (curEnv) {
            const wchar_t* p = curEnv;
            while (*p != 0) {
                const wchar_t* eq = p;
                while (*eq != 0 && *eq != L'=') ++eq;
                if (*eq == L'=' && eq > p) {
                    wchar_t kBuf[48]{};
                    size_t kl = static_cast<size_t>(eq - p);
                    if (kl >= 48u) kl = 47u;
                    for (size_t i = 0u; i < kl; ++i) kBuf[i] = p[i];
                    kBuf[kl] = 0;
                    uenvSetKv(tbl, kCap, kBuf, eq + 1);
                }
                while (*p != 0) ++p;
                ++p;
            }
            FreeEnvironmentStringsW(curEnv);
        }
    }

    // Compute exact UTF-16LE double-NUL block size
    size_t totalW = 1u;
    for (size_t i = 0u; i < kCap; ++i) {
        if (!tbl[i].inUse) continue;
        totalW += uenvWcsLen(tbl[i].name) + 1u + uenvWcsLen(tbl[i].val) + 1u;
    }
    auto* outBlk = static_cast<wchar_t*>(HeapAlloc(hHeap, 0x08u, totalW * sizeof(wchar_t)));
    if (!outBlk) {
        HeapFree(hHeap, 0u, tbl);
        SetLastError(UENV_ERR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    size_t pos = 0u;
    for (size_t i = 0u; i < kCap; ++i) {
        if (!tbl[i].inUse) continue;
        for (size_t k = 0u; tbl[i].name[k]; ++k) outBlk[pos++] = tbl[i].name[k];
        outBlk[pos++] = L'=';
        for (size_t k = 0u; tbl[i].val[k]; ++k) outBlk[pos++] = tbl[i].val[k];
        outBlk[pos++] = 0;
    }
    outBlk[pos] = 0;
    HeapFree(hHeap, 0u, tbl);

    *lpEnvironment = outBlk;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t DestroyEnvironmentBlock(void* lpEnvironment) noexcept {
    if (!lpEnvironment) { SetLastError(UENV_ERR_INVALID_PARAM); return 0; }
    int32_t ok = HeapFree(GetProcessHeap(), 0u, lpEnvironment);
    SetLastError(ok ? 0u : UENV_ERR_INVALID_PARAM);
    return ok;
}

__declspec(dllexport) int32_t ExpandEnvironmentStringsForUserW(
    void* hToken,
    const wchar_t* lpSrc,
    wchar_t* lpDest,
    uint32_t dwSize
) noexcept {
    if (!lpSrc || !lpDest || dwSize == 0u) { SetLastError(UENV_ERR_INVALID_PARAM); return 0; }
    void* envBlk = nullptr;
    if (!CreateEnvironmentBlock(&envBlk, hToken, 1) || !envBlk) return 0;

    const auto* envW = static_cast<const wchar_t*>(envBlk);
    uint32_t outPos = 0u;
    bool overflow = false;
    const wchar_t* p = lpSrc;
    while (*p != 0) {
        if (*p == L'%') {
            const wchar_t* close = p + 1;
            while (*close != 0 && *close != L'%') ++close;
            if (*close == L'%' && close > p + 1) {
                size_t nameLen = static_cast<size_t>(close - (p + 1));
                const wchar_t* val = uenvFindInBlockW(envW, p + 1, nameLen);
                if (val) {
                    for (size_t k = 0u; val[k]; ++k) {
                        if (outPos + 1u < dwSize) lpDest[outPos++] = val[k];
                        else overflow = true;
                    }
                    p = close + 1;
                    continue;
                }
            }
        }
        if (outPos + 1u < dwSize) lpDest[outPos++] = *p;
        else overflow = true;
        ++p;
    }
    lpDest[outPos] = 0;
    DestroyEnvironmentBlock(envBlk);

    if (overflow) {
        SetLastError(UENV_ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ExpandEnvironmentStringsForUserA(
    void* hToken,
    const char* lpSrc,
    char* lpDest,
    uint32_t dwSize
) noexcept {
    if (!lpSrc || !lpDest || dwSize == 0u) { SetLastError(UENV_ERR_INVALID_PARAM); return 0; }
    wchar_t srcW[512]{};
    size_t i = 0u;
    while (lpSrc[i] && i + 1u < 512u) {
        srcW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpSrc[i]));
        ++i;
    }
    srcW[i] = 0;
    wchar_t dstW[512]{};
    uint32_t lim = (dwSize < 512u) ? dwSize : 512u;
    if (!ExpandEnvironmentStringsForUserW(hToken, srcW, dstW, lim)) return 0;
    size_t k = 0u;
    while (dstW[k] && k + 1u < dwSize) {
        lpDest[k] = static_cast<char>(dstW[k] & 0xFFu);
        ++k;
    }
    lpDest[k] = '\0';
    SetLastError(0u);
    return 1;
}

struct UserProfileInfoW {
    uint32_t       dwSize;
    uint32_t       dwFlags;
    const wchar_t* lpUserName;
    const wchar_t* lpProfilePath;
    const wchar_t* lpDefaultPath;
    const wchar_t* lpServerName;
    const wchar_t* lpPolicyPath;
    void*          hProfile;
};

__declspec(dllexport) int32_t LoadUserProfileW(void* hToken, UserProfileInfoW* lpProfileInfo) noexcept {
    if (!hToken || !lpProfileInfo || lpProfileInfo->dwSize < sizeof(UserProfileInfoW)) {
        SetLastError(UENV_ERR_INVALID_PARAM);
        return 0;
    }
    lpProfileInfo->hProfile = reinterpret_cast<void*>(0x80000001ULL); // HKEY_CURRENT_USER
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t UnloadUserProfile(void* hToken, void* hProfile) noexcept {
    if (!hToken || !hProfile) { SetLastError(UENV_ERR_INVALID_HANDLE); return 0; }
    SetLastError(0u);
    return 1;
}

} // extern "C"
