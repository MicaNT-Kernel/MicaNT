/**
 * @file advapi32.cpp
 * @brief Sovereign Advanced Windows 32 Security & Registry DLL (advapi32.dll) for MicaNT System32.
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions!
 * Dynamically imports native NtOpenKey / NtCreateKey / NtQueryValueKey / NtSetValueKey /
 * NtDeleteValueKey / NtEnumerateValueKey / NtEnumerateKey / NtFlushKey / NtClose
 * from ntdll.dll via genuine PE32+ IAT chaining:
 *   reg.exe -> advapi32.dll (IAT) -> ntdll.dll (IAT) -> Ring 0 CmBareMetalEngine -> NTFS 3.1 regf Hives!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/shared/abi/cm_ldr.hpp"
#include "micant/shared/abi/lsa_audit.hpp"
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/shared/abi/scm_diag.hpp"
#include "micant/shared/abi/rpc_evtlog.hpp"

extern "C" {

// ============================================================================
// 0. Dynamic Imports from C:\Windows\System32\ntdll.dll (Real PE32+ IAT)
// ============================================================================

struct AdvUnicodeString {
    uint16_t length;
    uint16_t maximumLength;
    wchar_t* buffer;
};

struct AdvObjectAttributes {
    uint32_t          length;
    void*             rootDirectory;
    AdvUnicodeString* objectName;
    uint32_t          attributes;
    void*             securityDescriptor;
    void*             securityQualityOfService;
};

struct AdvWin32StartupInfoW {
    uint32_t cb;
    uint32_t pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX;
    uint32_t dwY;
    uint32_t dwXSize;
    uint32_t dwYSize;
    uint32_t dwXCountChars;
    uint32_t dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow;
    uint16_t cbReserved2;
    uint32_t pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};

struct AdvProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct Win32TokenPrivileges {
    uint32_t privilegeCount;
    micant::abi::MicaLuidAndAttributes privileges[16];
};

__declspec(dllimport) void     RtlInitUnicodeString(AdvUnicodeString* dst, const wchar_t* src) noexcept;
__declspec(dllimport) uint64_t NtOpenKey(void** keyHandle, void* rootHandle, const char* subKeyAscii) noexcept;
__declspec(dllimport) uint64_t NtCreateKey(void** keyHandle, void* rootHandle, const char* subKeyAscii, uint32_t* outDisposition) noexcept;
__declspec(dllimport) uint64_t NtQueryValueKey(void* keyHandle, const char* valueNameAscii, uint32_t* outType, void* dataBuf, uint32_t* inOutDataLen) noexcept;
__declspec(dllimport) uint64_t NtSetValueKey(void* keyHandle, const char* valueNameAscii, uint32_t type, const void* dataBuf, uint32_t dataLen) noexcept;
__declspec(dllimport) uint64_t NtDeleteValueKey(void* keyHandle, const char* valueNameAscii) noexcept;
__declspec(dllimport) uint64_t NtEnumerateValueKey(void* keyHandle, uint32_t index, char* outNameBuf, uint32_t nameCap, uint32_t* outType, void* outDataBuf, uint32_t* inOutDataLen) noexcept;
__declspec(dllimport) uint64_t NtEnumerateKey(void* keyHandle, uint32_t index, char* outNameBuf, uint32_t nameCap) noexcept;
__declspec(dllimport) uint64_t NtFlushKey(void* keyHandle) noexcept;
__declspec(dllimport) uint64_t NtClose(void* handle) noexcept;
__declspec(dllimport) uint64_t NtCreateUserProcess(void** processHandle, void** threadHandle, AdvObjectAttributes* imagePathAttr, uint64_t* outPid) noexcept;
__declspec(dllimport) uint64_t NtOpenProcessToken(void* processHandle, uint32_t desiredAccess, void** tokenHandle) noexcept;
__declspec(dllimport) uint64_t NtQueryInformationToken(void* tokenHandle, uint32_t infoClass, void* buf, uint32_t bufLen, uint32_t* returnLength) noexcept;
__declspec(dllimport) uint64_t NtAdjustPrivilegesToken(micant::abi::MicaAdjustPrivilegesReq* req) noexcept;
__declspec(dllimport) uint64_t NtFilterToken(micant::abi::MicaFilterTokenReq* req) noexcept;
__declspec(dllimport) uint64_t NtAccessCheck(micant::abi::MicaAccessCheckReq* req) noexcept;
__declspec(dllimport) uint64_t NtQuerySecurityTelemetry(micant::abi::MicaSrmTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtCreateKeyExMica(micant::abi::MicaCmCreateKeyExReq* req) noexcept;
__declspec(dllimport) uint64_t NtDeleteKey(void* keyHandle) noexcept;
__declspec(dllimport) uint64_t NtQueryKey(micant::abi::MicaCmQueryKeyReq* req) noexcept;
__declspec(dllimport) uint64_t NtNotifyChangeKey(micant::abi::MicaCmNotifyKeyReq* req) noexcept;
__declspec(dllimport) uint64_t NtSetKeySecurityMica(void* keyHandle, const micant::abi::MicaSecurityDescriptor* sd) noexcept;
__declspec(dllimport) uint64_t NtQueryKeySecurityMica(void* keyHandle, micant::abi::MicaSecurityDescriptor* outSd) noexcept;
__declspec(dllimport) void*    RtlGetProcessHeapMica() noexcept;
__declspec(dllimport) void*    RtlAllocateHeap(void* heapHandle, uint32_t flags, size_t size) noexcept;
__declspec(dllimport) uint64_t NtGenRandom(void* outBuf, uint32_t byteLen) noexcept;
__declspec(dllimport) uint64_t NtAlpcConnectPort(micant::abi::MicaAlpcConnectPortReq* req) noexcept;
__declspec(dllimport) uint64_t NtCreateToken(micant::abi::MicaCreateTokenReq* req) noexcept;
__declspec(dllimport) uint64_t NtImpersonateTokenMica(micant::abi::MicaImpersonateReq* req) noexcept;
__declspec(dllimport) uint64_t NtQuerySecurityAuditLogMica(uint32_t op, void* outBuf, uint32_t* inMaxOutCount) noexcept;
__declspec(dllimport) uint64_t NtLogonSessionOpMica(micant::abi::MicaLogonSessionOpReq* req) noexcept;
__declspec(dllimport) uint64_t NtEtwOpMica(micant::abi::MicaEtwOpReq* req) noexcept;
__declspec(dllimport) uint64_t NtScmOpMica(micant::abi::MicaScmOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtEventLogOpMica(micant::abi::MicaEventLogOpReq* req, uint32_t reqLen) noexcept;

static constexpr uint32_t WIN_ERROR_SUCCESS             = 0u;
static constexpr uint32_t WIN_ERROR_FILE_NOT_FOUND      = 2u;
static constexpr uint32_t WIN_ERROR_ACCESS_DENIED       = 5u;
static constexpr uint32_t WIN_ERROR_INVALID_HANDLE      = 6u;
static constexpr uint32_t WIN_ERROR_INVALID_PARAM       = 87u;
static constexpr uint32_t WIN_ERROR_INSUFFICIENT_BUFFER = 122u;
static constexpr uint32_t WIN_ERROR_NO_MORE_ITEMS       = 259u;
static constexpr uint32_t WIN_ERROR_NO_TOKEN            = 1008u;
static constexpr uint32_t WIN_ERROR_NOT_ALL_ASSIGNED    = 1300u;
static constexpr uint32_t WIN_ERROR_PRIVILEGE_NOT_HELD  = 1314u;
static constexpr uint32_t WIN_ERROR_LOGON_FAILURE       = 1326u;
static constexpr uint32_t WIN_ERROR_INVALID_SD          = 1338u;
static constexpr uint32_t WIN_ERROR_BAD_IMPERSONATION   = 1346u;

static inline void AdvSetLastError(uint32_t err) noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) *reinterpret_cast<uint32_t*>(teb + 0x68) = err;
#else
    (void)err;
#endif
}

static inline uint32_t AdvNtStatusToWin32(uint64_t st) noexcept {
    switch (static_cast<uint32_t>(st)) {
        case 0x00000000u: return WIN_ERROR_SUCCESS;
        case 0xC0000022u: return WIN_ERROR_ACCESS_DENIED;
        case 0xC0000008u: return WIN_ERROR_INVALID_HANDLE;
        case 0xC000000Du: return WIN_ERROR_INVALID_PARAM;
        case 0xC0000023u: return WIN_ERROR_INSUFFICIENT_BUFFER;
        case 0xC0000034u: return WIN_ERROR_FILE_NOT_FOUND;
        case 0x00000106u: return WIN_ERROR_NOT_ALL_ASSIGNED;
        case 0xC0000061u: return WIN_ERROR_PRIVILEGE_NOT_HELD;
        case 0xC000006Du: return WIN_ERROR_LOGON_FAILURE;
        case 0xC0000079u: return WIN_ERROR_INVALID_SD;
        case 0xC000007Cu: return WIN_ERROR_NO_TOKEN;
        case 0xC00000A5u: return WIN_ERROR_BAD_IMPERSONATION;
        default:          return WIN_ERROR_INVALID_PARAM;
    }
}

static constexpr uint32_t WIN_REG_SZ        = 1u;
static constexpr uint32_t WIN_REG_EXPAND_SZ = 2u;

static inline bool NtOk(uint64_t st) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0;
}

static void wideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) {
            dst[i] = (src[i] < 128) ? static_cast<char>(src[i]) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}


// ============================================================================
// 1. Live Binary Registry Hive APIs (Routed via ntdll.dll -> Ring 0 Cm)
// ============================================================================

__declspec(dllexport) int32_t RegOpenKeyExA(
    void* hKey,
    const char* lpSubKey,
    uint32_t ulOptions,
    uint32_t samDesired,
    void** phkResult
) noexcept {
    if (!phkResult) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    if (ulOptions != 0u || samDesired != 0u) {
        micant::abi::MicaCmCreateKeyExReq req{};
        req.rootHandle      = reinterpret_cast<uint64_t>(hKey);
        req.options         = ulOptions;
        req.desiredAccess   = samDesired;
        req.createIfMissing = 0u;
        size_t i = 0;
        if (lpSubKey) {
            while (lpSubKey[i] && i + 1 < sizeof(req.subKey)) { req.subKey[i] = lpSubKey[i]; ++i; }
        }
        req.subKey[i] = '\0';
        uint64_t st = NtCreateKeyExMica(&req);
        if (!NtOk(st)) return static_cast<int32_t>(AdvNtStatusToWin32(st));
        *phkResult = reinterpret_cast<void*>(req.outHandle);
        return static_cast<int32_t>(WIN_ERROR_SUCCESS);
    }
    uint64_t st = NtOpenKey(phkResult, hKey, lpSubKey ? lpSubKey : "");
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

__declspec(dllexport) int32_t RegOpenKeyExW(
    void* hKey,
    const wchar_t* lpSubKey,
    uint32_t ulOptions,
    uint32_t samDesired,
    void** phkResult
) noexcept {
    char subA[192];
    wideToAscii(lpSubKey, subA, sizeof(subA));
    return RegOpenKeyExA(hKey, subA, ulOptions, samDesired, phkResult);
}

__declspec(dllexport) int32_t RegCreateKeyExA(
    void* hKey,
    const char* lpSubKey,
    uint32_t /*Reserved*/,
    char* /*lpClass*/,
    uint32_t dwOptions,
    uint32_t samDesired,
    void* /*lpSecurityAttributes*/,
    void** phkResult,
    uint32_t* lpdwDisposition
) noexcept {
    if (!phkResult) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    if (dwOptions != 0u || samDesired != 0u) {
        micant::abi::MicaCmCreateKeyExReq req{};
        req.rootHandle      = reinterpret_cast<uint64_t>(hKey);
        req.options         = dwOptions;
        req.desiredAccess   = samDesired;
        req.createIfMissing = 1u;
        size_t i = 0;
        if (lpSubKey) {
            while (lpSubKey[i] && i + 1 < sizeof(req.subKey)) { req.subKey[i] = lpSubKey[i]; ++i; }
        }
        req.subKey[i] = '\0';
        uint64_t st = NtCreateKeyExMica(&req);
        if (!NtOk(st)) return static_cast<int32_t>(AdvNtStatusToWin32(st));
        *phkResult = reinterpret_cast<void*>(req.outHandle);
        if (lpdwDisposition) *lpdwDisposition = req.outDisposition;
        return static_cast<int32_t>(WIN_ERROR_SUCCESS);
    }
    uint32_t disp = 0;
    uint64_t st = NtCreateKey(phkResult, hKey, lpSubKey ? lpSubKey : "", &disp);
    if (!NtOk(st)) return static_cast<int32_t>(AdvNtStatusToWin32(st));
    if (lpdwDisposition) *lpdwDisposition = disp;
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegCreateKeyExW(
    void* hKey,
    const wchar_t* lpSubKey,
    uint32_t Reserved,
    wchar_t* /*lpClass*/,
    uint32_t dwOptions,
    uint32_t samDesired,
    void* lpSecurityAttributes,
    void** phkResult,
    uint32_t* lpdwDisposition
) noexcept {
    char subA[192];
    wideToAscii(lpSubKey, subA, sizeof(subA));
    return RegCreateKeyExA(hKey, subA, Reserved, nullptr, dwOptions, samDesired, lpSecurityAttributes, phkResult, lpdwDisposition);
}

__declspec(dllexport) int32_t RegQueryValueExW(
    void* hKey,
    const wchar_t* lpValueName,
    uint32_t* /*lpReserved*/,
    uint32_t* lpType,
    uint8_t* lpData,
    uint32_t* lpcbData
) noexcept {
    if (!lpcbData) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    char nameA[64];
    wideToAscii(lpValueName, nameA, sizeof(nameA));
    uint32_t type = 0;
    uint32_t len = *lpcbData;
    uint64_t st = NtQueryValueKey(hKey, nameA, &type, lpData, &len);
    if (!NtOk(st)) return static_cast<int32_t>(WIN_ERROR_FILE_NOT_FOUND);
    if (lpType) *lpType = type;
    *lpcbData = len;
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegQueryValueExA(
    void* hKey,
    const char* lpValueName,
    uint32_t* /*lpReserved*/,
    uint32_t* lpType,
    uint8_t* lpData,
    uint32_t* lpcbData
) noexcept {
    if (!lpcbData) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    uint8_t rawBuf[160]{};
    uint32_t rawLen = sizeof(rawBuf);
    uint32_t type = 0;
    uint64_t st = NtQueryValueKey(hKey, lpValueName ? lpValueName : "", &type, rawBuf, &rawLen);
    if (!NtOk(st)) return static_cast<int32_t>(WIN_ERROR_FILE_NOT_FOUND);
    if (lpType) *lpType = type;

    if (type == WIN_REG_SZ || type == WIN_REG_EXPAND_SZ) {
        uint32_t wchars = rawLen / 2;
        uint32_t needed = (wchars > 0) ? wchars : 1;
        if (lpData) {
            uint32_t cap = *lpcbData;
            uint32_t out = 0;
            for (uint32_t i = 0; i < wchars && out < cap; ++i) {
                uint16_t ch = static_cast<uint16_t>(rawBuf[i * 2]) |
                              (static_cast<uint16_t>(rawBuf[i * 2 + 1]) << 8);
                lpData[out++] = (ch < 128) ? static_cast<uint8_t>(ch) : '?';
            }
            if (cap > 0 && (out == 0 || lpData[out - 1] != 0)) {
                lpData[(out < cap) ? out : (cap - 1)] = 0;
            }
        }
        *lpcbData = needed;
        return static_cast<int32_t>(WIN_ERROR_SUCCESS);
    }

    if (lpData) {
        uint32_t cp = (*lpcbData < rawLen) ? *lpcbData : rawLen;
        for (uint32_t i = 0; i < cp; ++i) lpData[i] = rawBuf[i];
    }
    *lpcbData = rawLen;
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegSetValueExW(
    void* hKey,
    const wchar_t* lpValueName,
    uint32_t /*Reserved*/,
    uint32_t dwType,
    const uint8_t* lpData,
    uint32_t cbData
) noexcept {
    char nameA[64];
    wideToAscii(lpValueName, nameA, sizeof(nameA));
    uint64_t st = NtSetValueKey(hKey, nameA, dwType, lpData, cbData);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

__declspec(dllexport) int32_t RegSetValueExA(
    void* hKey,
    const char* lpValueName,
    uint32_t /*Reserved*/,
    uint32_t dwType,
    const uint8_t* lpData,
    uint32_t cbData
) noexcept {
    if ((dwType == WIN_REG_SZ || dwType == WIN_REG_EXPAND_SZ) && lpData) {
        // Store authentic UTF-16LE string inside binary regf hive!
        uint8_t utf16[160]{};
        uint32_t out = 0;
        for (uint32_t i = 0; i < cbData && out + 2 <= sizeof(utf16); ++i) {
            utf16[out++] = lpData[i];
            utf16[out++] = 0;
            if (lpData[i] == 0) break;
        }
        if (out == 0 || (out >= 2 && (utf16[out - 2] != 0 || utf16[out - 1] != 0))) {
            if (out + 2 <= sizeof(utf16)) { utf16[out++] = 0; utf16[out++] = 0; }
        }
        uint64_t st = NtSetValueKey(hKey, lpValueName ? lpValueName : "", dwType, utf16, out);
        return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
    }
    uint64_t st = NtSetValueKey(hKey, lpValueName ? lpValueName : "", dwType, lpData, cbData);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

__declspec(dllexport) int32_t RegDeleteValueA(void* hKey, const char* lpValueName) noexcept {
    uint64_t st = NtDeleteValueKey(hKey, lpValueName ? lpValueName : "");
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

__declspec(dllexport) int32_t RegDeleteValueW(void* hKey, const wchar_t* lpValueName) noexcept {
    char nameA[64];
    wideToAscii(lpValueName, nameA, sizeof(nameA));
    return RegDeleteValueA(hKey, nameA);
}

__declspec(dllexport) int32_t RegEnumValueA(
    void* hKey,
    uint32_t dwIndex,
    char* lpValueName,
    uint32_t* lpcchValueName,
    uint32_t* /*lpReserved*/,
    uint32_t* lpType,
    uint8_t* lpData,
    uint32_t* lpcbData
) noexcept {
    if (!lpValueName || !lpcchValueName) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    uint8_t rawBuf[160]{};
    uint32_t rawLen = sizeof(rawBuf);
    uint32_t type = 0;
    uint64_t st = NtEnumerateValueKey(hKey, dwIndex, lpValueName, *lpcchValueName, &type, rawBuf, &rawLen);
    if (!NtOk(st)) return static_cast<int32_t>(WIN_ERROR_NO_MORE_ITEMS);

    uint32_t nlen = 0;
    while (lpValueName[nlen] && nlen < *lpcchValueName) ++nlen;
    *lpcchValueName = nlen;
    if (lpType) *lpType = type;

    if (lpcbData) {
        if (type == WIN_REG_SZ || type == WIN_REG_EXPAND_SZ) {
            uint32_t wchars = rawLen / 2;
            if (lpData) {
                uint32_t cap = *lpcbData;
                uint32_t out = 0;
                for (uint32_t i = 0; i < wchars && out < cap; ++i) {
                    uint16_t ch = static_cast<uint16_t>(rawBuf[i * 2]) |
                                  (static_cast<uint16_t>(rawBuf[i * 2 + 1]) << 8);
                    lpData[out++] = (ch < 128) ? static_cast<uint8_t>(ch) : '?';
                }
                if (cap > 0 && (out == 0 || lpData[out - 1] != 0)) {
                    lpData[(out < cap) ? out : (cap - 1)] = 0;
                }
            }
            *lpcbData = (wchars > 0) ? wchars : 1;
        } else {
            if (lpData) {
                uint32_t cp = (*lpcbData < rawLen) ? *lpcbData : rawLen;
                for (uint32_t i = 0; i < cp; ++i) lpData[i] = rawBuf[i];
            }
            *lpcbData = rawLen;
        }
    }
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegEnumValueW(
    void* hKey,
    uint32_t dwIndex,
    wchar_t* lpValueName,
    uint32_t* lpcchValueName,
    uint32_t* /*lpReserved*/,
    uint32_t* lpType,
    uint8_t* lpData,
    uint32_t* lpcbData
) noexcept {
    if (!lpValueName || !lpcchValueName) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    char nameA[64]{};
    uint8_t rawBuf[160]{};
    uint32_t rawLen = sizeof(rawBuf);
    uint32_t type = 0;
    uint64_t st = NtEnumerateValueKey(hKey, dwIndex, nameA, sizeof(nameA), &type, rawBuf, &rawLen);
    if (!NtOk(st)) return static_cast<int32_t>(WIN_ERROR_NO_MORE_ITEMS);

    uint32_t cap = *lpcchValueName;
    uint32_t nlen = 0;
    while (nameA[nlen] && nlen + 1u < cap) {
        lpValueName[nlen] = static_cast<wchar_t>(static_cast<unsigned char>(nameA[nlen]));
        ++nlen;
    }
    if (cap > 0u) lpValueName[nlen] = 0;
    *lpcchValueName = nlen;
    if (lpType) *lpType = type;

    if (lpcbData) {
        if (lpData) {
            uint32_t cp = (*lpcbData < rawLen) ? *lpcbData : rawLen;
            for (uint32_t i = 0; i < cp; ++i) lpData[i] = rawBuf[i];
        }
        *lpcbData = rawLen;
    }
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegEnumKeyExA(
    void* hKey,
    uint32_t dwIndex,
    char* lpName,
    uint32_t* lpcchName,
    uint32_t* /*lpReserved*/,
    char* /*lpClass*/,
    uint32_t* /*lpcchClass*/,
    void* /*lpftLastWriteTime*/
) noexcept {
    if (!lpName || !lpcchName) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    uint64_t st = NtEnumerateKey(hKey, dwIndex, lpName, *lpcchName);
    if (!NtOk(st)) return static_cast<int32_t>(WIN_ERROR_NO_MORE_ITEMS);
    uint32_t nlen = 0;
    while (lpName[nlen] && nlen < *lpcchName) ++nlen;
    *lpcchName = nlen;
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegFlushKey(void* hKey) noexcept {
    uint64_t st = NtFlushKey(hKey);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
}

__declspec(dllexport) int32_t RegCloseKey(void* hKey) noexcept {
    uint64_t st = NtClose(hKey);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
}

// ============================================================================
// 2. Milestone 38: Authentic NT Security Reference Monitor & Access Token APIs
//    (advapi32.dll -> ntdll.dll -> Ring 0 BareMetalSecurityMonitor)
// ============================================================================

__declspec(dllexport) int32_t OpenProcessToken(
    void* ProcessHandle,
    uint32_t DesiredAccess,
    void** TokenHandle
) noexcept {
    if (!TokenHandle) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    *TokenHandle = nullptr;
    uint64_t st = NtOpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
    if (!NtOk(st)) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t GetTokenInformation(
    void* TokenHandle,
    uint32_t TokenInformationClass,
    void* TokenInformation,
    uint32_t TokenInformationLength,
    uint32_t* ReturnLength
) noexcept {
    if (!ReturnLength) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    micant::abi::MicaTokenSnapshot snap{};
    uint32_t snapLen = 0;
    uint64_t st = NtQueryInformationToken(
        TokenHandle, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT,
        &snap, static_cast<uint32_t>(sizeof(snap)), &snapLen);
    if (!NtOk(st)) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }

    auto writeBytes = [&](const void* src, uint32_t needed) noexcept -> int32_t {
        *ReturnLength = needed;
        if (!TokenInformation || TokenInformationLength < needed) {
            AdvSetLastError(WIN_ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        const auto* s = static_cast<const uint8_t*>(src);
        auto* d = static_cast<uint8_t*>(TokenInformation);
        for (uint32_t i = 0; i < needed; ++i) d[i] = s[i];
        AdvSetLastError(WIN_ERROR_SUCCESS);
        return 1;
    };

    switch (TokenInformationClass) {
        case micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT:
            return writeBytes(&snap, static_cast<uint32_t>(sizeof(snap)));
        case micant::abi::MICA_TOKEN_INFO_USER:
            return writeBytes(&snap.userSid, static_cast<uint32_t>(sizeof(snap.userSid)));
        case micant::abi::MICA_TOKEN_INFO_OWNER:
            return writeBytes(&snap.userSid, static_cast<uint32_t>(sizeof(snap.userSid)));
        case micant::abi::MICA_TOKEN_INFO_PRIMARY_GROUP:
            return writeBytes(&snap.primaryGroupSid, static_cast<uint32_t>(sizeof(snap.primaryGroupSid)));
        case micant::abi::MICA_TOKEN_INFO_TYPE:
            return writeBytes(&snap.tokenType, sizeof(uint32_t));
        case micant::abi::MICA_TOKEN_INFO_ELEVATION_TYPE:
            return writeBytes(&snap.elevationType, sizeof(uint32_t));
        case micant::abi::MICA_TOKEN_INFO_ELEVATION:
            return writeBytes(&snap.isElevated, sizeof(uint32_t));
        case micant::abi::MICA_TOKEN_INFO_IS_RESTRICTED:
            return writeBytes(&snap.isRestricted, sizeof(uint32_t));
        case micant::abi::MICA_TOKEN_INFO_INTEGRITY_LEVEL: {
            micant::abi::MicaSidAndAttributes label{};
            label.sid = micant::abi::makeMandatoryLabelSid(snap.integrityRid);
            label.attributes = micant::abi::MICA_SE_GROUP_INTEGRITY | micant::abi::MICA_SE_GROUP_INTEGRITY_ENABLED;
            return writeBytes(&label, static_cast<uint32_t>(sizeof(label)));
        }
        case micant::abi::MICA_TOKEN_INFO_PRIVILEGES: {
            Win32TokenPrivileges tp{};
            uint32_t cnt = 0;
            for (uint32_t id = 0; id <= micant::abi::MICA_SE_MAX_PRIVILEGE_ID && cnt < 16u; ++id) {
                uint64_t bit = (1ULL << id);
                if ((snap.privilegesPresent & bit) != 0ULL) {
                    tp.privileges[cnt].luid.lowPart  = id;
                    tp.privileges[cnt].luid.highPart = 0;
                    uint32_t a = 0;
                    if (snap.privilegesEnabledByDefault & bit) a |= micant::abi::MICA_SE_PRIVILEGE_ENABLED_BY_DEFAULT;
                    if (snap.privilegesEnabled & bit)          a |= micant::abi::MICA_SE_PRIVILEGE_ENABLED;
                    tp.privileges[cnt].attributes = a;
                    ++cnt;
                }
            }
            tp.privilegeCount = cnt;
            return writeBytes(&tp, static_cast<uint32_t>(sizeof(uint32_t) + cnt * sizeof(micant::abi::MicaLuidAndAttributes)));
        }
        default:
            AdvSetLastError(WIN_ERROR_INVALID_PARAM);
            return 0;
    }
}

__declspec(dllexport) int32_t AdjustTokenPrivileges(
    void* TokenHandle,
    int32_t DisableAllPrivileges,
    const Win32TokenPrivileges* NewState,
    uint32_t /*BufferLength*/,
    void* /*PreviousState*/,
    uint32_t* /*ReturnLength*/
) noexcept {
    micant::abi::MicaAdjustPrivilegesReq req{};
    req.tokenHandle = reinterpret_cast<uint64_t>(TokenHandle);
    req.disableAllPrivileges = DisableAllPrivileges ? 1u : 0u;
    if (!DisableAllPrivileges && NewState) {
        uint32_t cnt = (NewState->privilegeCount <= 16u) ? NewState->privilegeCount : 16u;
        req.privilegeCount = cnt;
        for (uint32_t i = 0; i < cnt; ++i) {
            req.privileges[i] = NewState->privileges[i];
        }
    }
    uint64_t st = NtAdjustPrivilegesToken(&req);
    if (!NtOk(st)) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }
    // Authentic Win32 contract: returns TRUE (1) even on STATUS_NOT_ALL_ASSIGNED, setting LastError=1300!
    AdvSetLastError((static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_NOT_ALL_ASSIGNED)
                    ? WIN_ERROR_NOT_ALL_ASSIGNED : WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t DuplicateTokenEx(
    void* hExistingToken,
    uint32_t dwDesiredAccess,
    void* /*lpTokenAttributes*/,
    uint32_t /*ImpersonationLevel*/,
    uint32_t TokenType,
    void** phNewToken
) noexcept {
    if (!phNewToken) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    *phNewToken = nullptr;
    micant::abi::MicaFilterTokenReq req{};
    req.existingTokenHandle = reinterpret_cast<uint64_t>(hExistingToken);
    req.desiredAccess       = dwDesiredAccess ? dwDesiredAccess : micant::abi::MICA_TOKEN_ALL_ACCESS;
    req.newTokenType        = TokenType ? TokenType : micant::abi::MICA_TOKEN_PRIMARY;
    uint64_t st = NtFilterToken(&req);
    if (!NtOk(st)) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }
    *phNewToken = reinterpret_cast<void*>(req.outNewTokenHandle);
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t CreateRestrictedToken(
    void* ExistingTokenHandle,
    uint32_t Flags,
    uint32_t DisableSidCount,
    const micant::abi::MicaSidAndAttributes* SidsToDisable,
    uint32_t DeletePrivilegeCount,
    const micant::abi::MicaLuidAndAttributes* PrivilegesToDelete,
    uint32_t RestrictedSidCount,
    const micant::abi::MicaSidAndAttributes* SidsToRestrict,
    void** NewTokenHandle
) noexcept {
    if (!NewTokenHandle) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    *NewTokenHandle = nullptr;
    micant::abi::MicaFilterTokenReq req{};
    req.existingTokenHandle = reinterpret_cast<uint64_t>(ExistingTokenHandle);
    req.flags               = Flags;
    req.desiredAccess       = micant::abi::MICA_TOKEN_ALL_ACCESS;
    req.newTokenType        = micant::abi::MICA_TOKEN_PRIMARY;
    if (SidsToDisable) {
        uint32_t dc = (DisableSidCount <= 4u) ? DisableSidCount : 4u;
        req.disableSidCount = dc;
        for (uint32_t i = 0; i < dc; ++i) req.disableSids[i] = SidsToDisable[i].sid;
    }
    if (PrivilegesToDelete) {
        for (uint32_t i = 0; i < DeletePrivilegeCount; ++i) {
            uint32_t id = PrivilegesToDelete[i].luid.lowPart;
            if (id <= micant::abi::MICA_SE_MAX_PRIVILEGE_ID) {
                req.privilegesToDeleteMask |= (1ULL << id);
            }
        }
    }
    if (SidsToRestrict) {
        uint32_t rc = (RestrictedSidCount <= micant::abi::MICA_TOKEN_MAX_RESTRICTED_SIDS)
                    ? RestrictedSidCount : micant::abi::MICA_TOKEN_MAX_RESTRICTED_SIDS;
        req.restrictedSidCount = rc;
        for (uint32_t i = 0; i < rc; ++i) req.restrictedSids[i] = SidsToRestrict[i].sid;
    }
    uint64_t st = NtFilterToken(&req);
    if (!NtOk(st)) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }
    *NewTokenHandle = reinterpret_cast<void*>(req.outNewTokenHandle);
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t FilterTokenMica(micant::abi::MicaFilterTokenReq* req) noexcept {
    if (!req) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    uint64_t st = NtFilterToken(req);
    if (!NtOk(st)) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t CheckTokenMembership(
    void* TokenHandle,
    const micant::abi::MicaSid* SidToCheck,
    int32_t* IsMember
) noexcept {
    if (!SidToCheck || !IsMember) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    *IsMember = 0;
    void* hTok = TokenHandle;
    bool openedTemp = false;
    if (!hTok) {
        uint64_t ost = NtOpenProcessToken(reinterpret_cast<void*>(-1), micant::abi::MICA_TOKEN_QUERY, &hTok);
        if (!NtOk(ost) || !hTok) { AdvSetLastError(AdvNtStatusToWin32(ost)); return 0; }
        openedTemp = true;
    }
    micant::abi::MicaTokenSnapshot snap{};
    uint32_t retLen = 0;
    uint64_t qst = NtQueryInformationToken(
        hTok, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &snap, static_cast<uint32_t>(sizeof(snap)), &retLen);
    if (openedTemp) NtClose(hTok);
    if (!NtOk(qst)) { AdvSetLastError(AdvNtStatusToWin32(qst)); return 0; }

    bool found = snap.userSid.equals(*SidToCheck);
    for (uint32_t i = 0; !found && i < snap.groupCount && i < micant::abi::MICA_TOKEN_MAX_GROUPS; ++i) {
        const auto& g = snap.groups[i];
        if (g.sid.equals(*SidToCheck) &&
            (g.attributes & micant::abi::MICA_SE_GROUP_ENABLED) != 0u &&
            (g.attributes & micant::abi::MICA_SE_GROUP_USE_FOR_DENY_ONLY) == 0u) {
            found = true;
        }
    }
    *IsMember = found ? 1 : 0;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t AccessCheckMica(
    void* TokenHandle,
    const micant::abi::MicaSecurityDescriptor* SecurityDescriptor,
    uint32_t DesiredAccess,
    uint32_t* GrantedAccess,
    int32_t* AccessStatus
) noexcept {
    if (!SecurityDescriptor || !GrantedAccess || !AccessStatus) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    micant::abi::MicaAccessCheckReq req{};
    req.tokenHandle          = reinterpret_cast<uint64_t>(TokenHandle);
    req.desiredAccess        = DesiredAccess;
    req.securityDescriptorVa = reinterpret_cast<uint64_t>(SecurityDescriptor);
    uint64_t st = NtAccessCheck(&req);
    if (!NtOk(st)) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }
    *GrantedAccess = req.outGrantedAccess;
    *AccessStatus  = (req.outAccessStatus == 0u) ? 1 : 0;
    AdvSetLastError((req.outAccessStatus == 0u) ? WIN_ERROR_SUCCESS : AdvNtStatusToWin32(req.outAccessStatus));
    return 1;
}

__declspec(dllexport) int32_t CreateProcessAsUserW(
    void* hToken,
    const wchar_t* lpApplicationName,
    wchar_t* lpCommandLine,
    void* /*lpProcessAttributes*/,
    void* /*lpThreadAttributes*/,
    int32_t /*bInheritHandles*/,
    uint32_t /*dwCreationFlags*/,
    void* /*lpEnvironment*/,
    const wchar_t* /*lpCurrentDirectory*/,
    void* lpStartupInfo,
    AdvProcessInformation* lpProcessInformation
) noexcept {
    if (!lpApplicationName) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    AdvUnicodeString uPath{0, 0, nullptr};
    RtlInitUnicodeString(&uPath, lpApplicationName);

    micant::abi::MicaStartupStdio stdio{};
    if (hToken != nullptr) {
        stdio.flags        |= micant::abi::MICA_STARTF_USETOKEN;
        stdio.hPrimaryToken = reinterpret_cast<uint64_t>(hToken);
    }
    if (lpStartupInfo) {
        const auto* si = static_cast<const AdvWin32StartupInfoW*>(lpStartupInfo);
        if ((si->dwFlags & micant::abi::MICA_STARTF_USESTDHANDLES) != 0) {
            stdio.flags     |= micant::abi::MICA_STARTF_USESTDHANDLES;
            stdio.hStdInput  = reinterpret_cast<uint64_t>(si->hStdInput);
            stdio.hStdOutput = reinterpret_cast<uint64_t>(si->hStdOutput);
            stdio.hStdError  = reinterpret_cast<uint64_t>(si->hStdError);
        }
    }

    AdvObjectAttributes oa{};
    oa.length             = sizeof(AdvObjectAttributes);
    oa.rootDirectory      = reinterpret_cast<void*>(lpCommandLine);
    oa.objectName         = &uPath;
    oa.attributes         = 0x00000040u;
    oa.securityDescriptor = (stdio.flags != 0u) ? &stdio : nullptr;

    void* hProc = nullptr;
    void* hThr  = nullptr;
    uint64_t pid = 0;
    uint64_t st = NtCreateUserProcess(&hProc, &hThr, &oa, &pid);
    if (!NtOk(st) || pid == 0) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }
    if (lpProcessInformation) {
        lpProcessInformation->hProcess    = hProc;
        lpProcessInformation->hThread     = hThr;
        lpProcessInformation->dwProcessId = static_cast<uint32_t>(pid);
        lpProcessInformation->dwThreadId  = static_cast<uint32_t>(pid + 100);
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t QuerySecurityTelemetryMica(micant::abi::MicaSrmTelemetry* outTel) noexcept {
    if (!outTel) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    uint64_t st = NtQuerySecurityTelemetry(outTel);
    if (!NtOk(st)) { AdvSetLastError(AdvNtStatusToWin32(st)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

// ============================================================================
// 2a. Milestone 56: Authentic NT LSA, Impersonation, NtCreateToken & Audit APIs
//     (0 Direct Syscalls — 100% ntdll.dll IAT + \LsaAuthenticationPort ALPC!)
// ============================================================================

static void advCopyAscii(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

__declspec(dllexport) int32_t CreateTokenMica(micant::abi::MicaCreateTokenReq* req) noexcept {
    if (!req) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    uint64_t st = NtCreateToken(req);
    if (!NtOk(st)) { AdvSetLastError(AdvNtStatusToWin32(st)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t ImpersonateLoggedOnUser(void* hToken) noexcept {
    if (!hToken) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaImpersonateReq req{};
    req.op                 = micant::abi::MICA_IMP_OP_SET_TOKEN;
    req.impersonationLevel = micant::abi::MICA_SECURITY_IMPERSONATION;
    req.tokenHandle        = reinterpret_cast<uint64_t>(hToken);
    uint64_t st = NtImpersonateTokenMica(&req);
    if (!NtOk(st)) { AdvSetLastError(AdvNtStatusToWin32(st)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t ImpersonateSelf(uint32_t ImpersonationLevel) noexcept {
    micant::abi::MicaImpersonateReq req{};
    req.op                 = micant::abi::MICA_IMP_OP_SELF;
    req.impersonationLevel = ImpersonationLevel;
    uint64_t st = NtImpersonateTokenMica(&req);
    if (!NtOk(st)) { AdvSetLastError(AdvNtStatusToWin32(st)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t RevertToSelf() noexcept {
    micant::abi::MicaImpersonateReq req{};
    req.op = micant::abi::MICA_IMP_OP_REVERT;
    uint64_t st = NtImpersonateTokenMica(&req);
    if (!NtOk(st)) { AdvSetLastError(AdvNtStatusToWin32(st)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t OpenThreadToken(
    void* /*ThreadHandle*/,
    uint32_t DesiredAccess,
    int32_t OpenAsSelf,
    void** TokenHandle
) noexcept {
    if (!TokenHandle) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    *TokenHandle = nullptr;
    micant::abi::MicaImpersonateReq req{};
    req.op            = micant::abi::MICA_IMP_OP_OPEN_THREAD_TOKEN;
    req.desiredAccess = DesiredAccess ? DesiredAccess : micant::abi::MICA_TOKEN_QUERY;
    req.openAsSelf    = OpenAsSelf ? 1u : 0u;
    uint64_t st = NtImpersonateTokenMica(&req);
    if (!NtOk(st) || req.outTokenHandle == 0ULL) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0;
    }
    *TokenHandle = reinterpret_cast<void*>(req.outTokenHandle);
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t LogonUserA(
    const char* lpszUsername,
    const char* lpszDomain,
    const char* lpszPassword,
    uint32_t dwLogonType,
    uint32_t /*dwLogonProvider*/,
    void** phToken
) noexcept {
    if (!lpszUsername || !lpszPassword || !phToken) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    *phToken = nullptr;

    micant::abi::MicaLsaAuthMsg msg{};
    msg.magic     = micant::abi::MICA_SRM_LSA_56_MAGIC;
    msg.op        = micant::abi::MICA_LSA_RPC_LOGON_USER;
    msg.logonType = dwLogonType ? dwLogonType : micant::abi::MICA_LOGON32_LOGON_INTERACTIVE;
    msg.status    = micant::abi::MICA_STATUS_LOGON_FAILURE;
    advCopyAscii(msg.userName, sizeof(msg.userName), lpszUsername);
    advCopyAscii(msg.domainName, sizeof(msg.domainName), (lpszDomain && lpszDomain[0]) ? lpszDomain : "MICANT-SMP");
    advCopyAscii(msg.password, sizeof(msg.password), lpszPassword);

    micant::abi::MicaAlpcConnectPortReq creq{};
    advCopyAscii(creq.portName, sizeof(creq.portName), micant::abi::MICA_LSA_AUTH_PORT_NAME);
    creq.connectDataVa  = reinterpret_cast<uint64_t>(&msg);
    creq.connectDataLen = static_cast<uint32_t>(sizeof(msg));

    uint64_t st = NtAlpcConnectPort(&creq);
    if (creq.outClientPortHandle != 0ULL) {
        (void)NtClose(reinterpret_cast<void*>(creq.outClientPortHandle));
    }
    if (!NtOk(st)) {
        AdvSetLastError(WIN_ERROR_LOGON_FAILURE);
        return 0;
    }
    if (msg.status != 0u || msg.outTokenHandle == 0ULL) {
        AdvSetLastError(AdvNtStatusToWin32(msg.status ? msg.status : micant::abi::MICA_STATUS_LOGON_FAILURE));
        return 0;
    }
    *phToken = reinterpret_cast<void*>(msg.outTokenHandle);
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t LogonUserW(
    const wchar_t* lpszUsername,
    const wchar_t* lpszDomain,
    const wchar_t* lpszPassword,
    uint32_t dwLogonType,
    uint32_t dwLogonProvider,
    void** phToken
) noexcept {
    if (!lpszUsername || !lpszPassword || !phToken) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    char userA[32]{};
    char domA[32]{};
    char passA[64]{};
    wideToAscii(lpszUsername, userA, sizeof(userA));
    if (lpszDomain) wideToAscii(lpszDomain, domA, sizeof(domA));
    wideToAscii(lpszPassword, passA, sizeof(passA));
    return LogonUserA(userA, lpszDomain ? domA : nullptr, passA, dwLogonType, dwLogonProvider, phToken);
}

__declspec(dllexport) int32_t LsaLogoffSessionMica(micant::abi::MicaLuid logonId) noexcept {
    micant::abi::MicaLsaAuthMsg msg{};
    msg.magic     = micant::abi::MICA_SRM_LSA_56_MAGIC;
    msg.op        = micant::abi::MICA_LSA_RPC_LOGOFF_SESSION;
    msg.logonLuid = logonId;
    msg.status    = 0xC0000001u;

    micant::abi::MicaAlpcConnectPortReq creq{};
    advCopyAscii(creq.portName, sizeof(creq.portName), micant::abi::MICA_LSA_AUTH_PORT_NAME);
    creq.connectDataVa  = reinterpret_cast<uint64_t>(&msg);
    creq.connectDataLen = static_cast<uint32_t>(sizeof(msg));

    uint64_t st = NtAlpcConnectPort(&creq);
    if (creq.outClientPortHandle != 0ULL) {
        (void)NtClose(reinterpret_cast<void*>(creq.outClientPortHandle));
    }
    if (NtOk(st) && msg.status == 0u) {
        AdvSetLastError(WIN_ERROR_SUCCESS);
        return 1;
    }
    // Fallback direct kernel termination if lsass daemon already stopped
    micant::abi::MicaLogonSessionOpReq kreq{};
    kreq.op      = micant::abi::MICA_LSA_KOP_TERMINATE_SESSION;
    kreq.logonId = logonId;
    uint64_t kst = NtLogonSessionOpMica(&kreq);
    if (!NtOk(kst)) { AdvSetLastError(AdvNtStatusToWin32(kst)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t QuerySecurityAuditLogMica(
    micant::abi::MicaSecurityAuditEntry* outEntries,
    uint32_t maxCount,
    uint32_t* outActualCount
) noexcept {
    if (!outEntries || maxCount == 0u || !outActualCount) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    uint32_t count = maxCount;
    uint64_t st = NtQuerySecurityAuditLogMica(1u, outEntries, &count);
    if (!NtOk(st)) { AdvSetLastError(AdvNtStatusToWin32(st)); return 0; }
    *outActualCount = count;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t QuerySrmLsaTelemetryMica(micant::abi::MicaSrmLsaTelemetry* outTel) noexcept {
    if (!outTel) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    uint64_t st = NtQuerySecurityAuditLogMica(0u, outTel, nullptr);
    if (!NtOk(st)) { AdvSetLastError(AdvNtStatusToWin32(st)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t LogonSessionOpMica(micant::abi::MicaLogonSessionOpReq* req) noexcept {
    if (!req) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    uint64_t st = NtLogonSessionOpMica(req);
    if (!NtOk(st)) { AdvSetLastError(AdvNtStatusToWin32(st)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

// ============================================================================
// 2b. Milestone 54: Advanced Configuration Manager Win32 APIs (0 Syscalls!)
// ============================================================================

__declspec(dllexport) int32_t RegCreateKeyLinkMica(
    void* hKey,
    const char* lpSubKey,
    const char* lpTargetPath,
    void** phkResult,
    uint32_t* lpdwDisposition
) noexcept {
    if (!phkResult || !lpSubKey || !lpTargetPath) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    micant::abi::MicaCmCreateKeyExReq req{};
    req.rootHandle      = reinterpret_cast<uint64_t>(hKey);
    req.options         = micant::abi::MICA_REG_OPTION_CREATE_LINK | micant::abi::MICA_REG_OPTION_VOLATILE;
    req.desiredAccess   = micant::abi::MICA_KEY_ALL_ACCESS;
    req.createIfMissing = 1u;
    for (size_t i = 0; lpSubKey[i] && i + 1 < sizeof(req.subKey); ++i) req.subKey[i] = lpSubKey[i];
    for (size_t i = 0; lpTargetPath[i] && i + 1 < sizeof(req.symlinkTarget); ++i) req.symlinkTarget[i] = lpTargetPath[i];
    uint64_t st = NtCreateKeyExMica(&req);
    if (!NtOk(st)) return static_cast<int32_t>(AdvNtStatusToWin32(st));
    *phkResult = reinterpret_cast<void*>(req.outHandle);
    if (lpdwDisposition) *lpdwDisposition = req.outDisposition;
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegDeleteKeyA(void* hKey, const char* lpSubKey) noexcept {
    if (!lpSubKey) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    void* hTarget = nullptr;
    int32_t openRc = RegOpenKeyExA(hKey, lpSubKey, micant::abi::MICA_REG_OPTION_OPEN_LINK, micant::abi::MICA_KEY_DELETE, &hTarget);
    if (openRc != 0 || !hTarget) return openRc ? openRc : static_cast<int32_t>(WIN_ERROR_FILE_NOT_FOUND);
    uint64_t st = NtDeleteKey(hTarget);
    (void)NtClose(hTarget);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

__declspec(dllexport) int32_t RegDeleteKeyW(void* hKey, const wchar_t* lpSubKey) noexcept {
    char subA[192];
    wideToAscii(lpSubKey, subA, sizeof(subA));
    return RegDeleteKeyA(hKey, subA);
}

__declspec(dllexport) int32_t RegQueryInfoKeyMica(void* hKey, micant::abi::MicaCmQueryKeyReq* outInfo) noexcept {
    if (!hKey || !outInfo) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    outInfo->keyHandle = reinterpret_cast<uint64_t>(hKey);
    uint64_t st = NtQueryKey(outInfo);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

__declspec(dllexport) int32_t RegNotifyChangeKeyValue(
    void* hKey,
    int32_t bWatchSubtree,
    uint32_t dwNotifyFilter,
    void* hEvent,
    int32_t fAsynchronous
) noexcept {
    if (!hKey || !hEvent || dwNotifyFilter == 0u) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    micant::abi::MicaCmNotifyKeyReq req{};
    req.keyHandle    = reinterpret_cast<uint64_t>(hKey);
    req.eventHandle  = reinterpret_cast<uint64_t>(hEvent);
    req.watchSubtree = bWatchSubtree ? 1u : 0u;
    req.notifyFilter = dwNotifyFilter;
    req.asynchronous = fAsynchronous ? 1u : 0u;
    uint64_t st = NtNotifyChangeKey(&req);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

__declspec(dllexport) int32_t RegSetKeySecurityMica(
    void* hKey,
    const micant::abi::MicaSecurityDescriptor* pSd
) noexcept {
    if (!hKey || !pSd) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    uint64_t st = NtSetKeySecurityMica(hKey, pSd);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

__declspec(dllexport) int32_t RegGetKeySecurityMica(
    void* hKey,
    micant::abi::MicaSecurityDescriptor* pOutSd
) noexcept {
    if (!hKey || !pOutSd) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    uint64_t st = NtQueryKeySecurityMica(hKey, pOutSd);
    return NtOk(st) ? static_cast<int32_t>(WIN_ERROR_SUCCESS) : static_cast<int32_t>(AdvNtStatusToWin32(st));
}

// ============================================================================
// 3. Milestone 70: Authentic Ring-0-Backed Windows NT Service Control Manager
//    (SCM) APIs — ZERO direct syscalls (IAT -> ntdll.dll!NtScmOpMica SSN 0xFE!)
// ============================================================================

struct Win32ServiceStatus {
    uint32_t dwServiceType;
    uint32_t dwCurrentState;
    uint32_t dwControlsAccepted;
    uint32_t dwWin32ExitCode;
    uint32_t dwServiceSpecificExitCode;
    uint32_t dwCheckPoint;
    uint32_t dwWaitHint;
};
static_assert(sizeof(Win32ServiceStatus) == 28);

struct Win32EnumServiceStatusProcessW {
    wchar_t* lpServiceName;
    wchar_t* lpDisplayName;
    micant::abi::MicaServiceStatusProcess ServiceStatusProcess;
    uint32_t pad0;
};
static_assert(sizeof(Win32EnumServiceStatusProcessW) == 56);

struct Win32QueryServiceConfigW {
    uint32_t dwServiceType;
    uint32_t dwStartType;
    uint32_t dwErrorControl;
    uint32_t pad0;
    wchar_t* lpBinaryPathName;
    wchar_t* lpLoadOrderGroup;
    uint32_t dwTagId;
    uint32_t pad1;
    wchar_t* lpDependencies;
    wchar_t* lpServiceStartName;
    wchar_t* lpDisplayName;
};
static_assert(sizeof(Win32QueryServiceConfigW) == 64);

static void advScmCopyWToA(char* dst, size_t cap, const wchar_t* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = static_cast<char>(src[i] & 0x7Fu); ++i; }
    }
    dst[i] = '\0';
}

static void advScmCopyAToA(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

static size_t advScmLenA(const char* s) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n]) ++n;
    return n;
}

static void advScmCopyStatus28(const micant::abi::MicaServiceStatusProcess& src, Win32ServiceStatus& dst) noexcept {
    dst.dwServiceType             = src.dwServiceType;
    dst.dwCurrentState            = src.dwCurrentState;
    dst.dwControlsAccepted        = src.dwControlsAccepted;
    dst.dwWin32ExitCode           = src.dwWin32ExitCode;
    dst.dwServiceSpecificExitCode = src.dwServiceSpecificExitCode;
    dst.dwCheckPoint              = src.dwCheckPoint;
    dst.dwWaitHint                = src.dwWaitHint;
}

__declspec(dllexport) void* OpenSCManagerW(const wchar_t* /*lpMachineName*/, const wchar_t* /*lpDatabaseName*/, uint32_t dwDesiredAccess) noexcept {
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_OPEN_MANAGER;
    req.param0 = dwDesiredAccess;
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) void* OpenSCManagerA(const char* /*lpMachineName*/, const char* /*lpDatabaseName*/, uint32_t dwDesiredAccess) noexcept {
    return OpenSCManagerW(nullptr, nullptr, dwDesiredAccess);
}

__declspec(dllexport) int32_t CloseServiceHandle(void* hSCObject) noexcept {
    if (!hSCObject) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_CLOSE_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hSCObject);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) void* CreateServiceW(
    void* hSCManager, const wchar_t* lpServiceName, const wchar_t* lpDisplayName,
    uint32_t dwDesiredAccess, uint32_t dwServiceType, uint32_t dwStartType,
    uint32_t dwErrorControl, const wchar_t* lpBinaryPathName,
    const wchar_t* /*lpLoadOrderGroup*/, uint32_t* /*lpdwTagId*/,
    const wchar_t* /*lpDependencies*/, const wchar_t* /*lpServiceStartName*/,
    const wchar_t* /*lpPassword*/
) noexcept {
    if (!hSCManager || !lpServiceName || !lpServiceName[0]) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return nullptr; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_CREATE_SERVICE;
    req.handle = reinterpret_cast<uint64_t>(hSCManager);
    req.param0 = dwDesiredAccess;
    req.param1 = dwServiceType;
    req.param2 = dwStartType;
    req.param3 = dwErrorControl;
    advScmCopyWToA(req.serviceName, sizeof(req.serviceName), lpServiceName);
    advScmCopyWToA(req.displayName, sizeof(req.displayName), lpDisplayName ? lpDisplayName : lpServiceName);
    advScmCopyWToA(req.binaryPath,  sizeof(req.binaryPath),  lpBinaryPathName);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) void* CreateServiceA(
    void* hSCManager, const char* lpServiceName, const char* lpDisplayName,
    uint32_t dwDesiredAccess, uint32_t dwServiceType, uint32_t dwStartType,
    uint32_t dwErrorControl, const char* lpBinaryPathName,
    const char* /*lpLoadOrderGroup*/, uint32_t* /*lpdwTagId*/,
    const char* /*lpDependencies*/, const char* /*lpServiceStartName*/,
    const char* /*lpPassword*/
) noexcept {
    if (!hSCManager || !lpServiceName || !lpServiceName[0]) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return nullptr; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_CREATE_SERVICE;
    req.handle = reinterpret_cast<uint64_t>(hSCManager);
    req.param0 = dwDesiredAccess;
    req.param1 = dwServiceType;
    req.param2 = dwStartType;
    req.param3 = dwErrorControl;
    advScmCopyAToA(req.serviceName, sizeof(req.serviceName), lpServiceName);
    advScmCopyAToA(req.displayName, sizeof(req.displayName), lpDisplayName ? lpDisplayName : lpServiceName);
    advScmCopyAToA(req.binaryPath,  sizeof(req.binaryPath),  lpBinaryPathName);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) void* OpenServiceW(void* hSCManager, const wchar_t* lpServiceName, uint32_t dwDesiredAccess) noexcept {
    if (!hSCManager || !lpServiceName) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return nullptr; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_OPEN_SERVICE;
    req.handle = reinterpret_cast<uint64_t>(hSCManager);
    req.param0 = dwDesiredAccess;
    advScmCopyWToA(req.serviceName, sizeof(req.serviceName), lpServiceName);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) void* OpenServiceA(void* hSCManager, const char* lpServiceName, uint32_t dwDesiredAccess) noexcept {
    if (!hSCManager || !lpServiceName) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return nullptr; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_OPEN_SERVICE;
    req.handle = reinterpret_cast<uint64_t>(hSCManager);
    req.param0 = dwDesiredAccess;
    advScmCopyAToA(req.serviceName, sizeof(req.serviceName), lpServiceName);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) int32_t DeleteService(void* hService) noexcept {
    if (!hService) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_DELETE_SERVICE;
    req.handle = reinterpret_cast<uint64_t>(hService);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t StartServiceW(void* hService, uint32_t /*dwNumServiceArgs*/, const wchar_t** /*lpServiceArgVectors*/) noexcept {
    if (!hService) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_START_SERVICE;
    req.handle = reinterpret_cast<uint64_t>(hService);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t StartServiceA(void* hService, uint32_t dwNumServiceArgs, const char** /*lpServiceArgVectors*/) noexcept {
    return StartServiceW(hService, dwNumServiceArgs, nullptr);
}

__declspec(dllexport) int32_t ControlService(void* hService, uint32_t dwControl, Win32ServiceStatus* lpServiceStatus) noexcept {
    if (!hService || !lpServiceStatus) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_CONTROL_SERVICE;
    req.handle = reinterpret_cast<uint64_t>(hService);
    req.param0 = dwControl;
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    advScmCopyStatus28(req.status, *lpServiceStatus);
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t QueryServiceStatus(void* hService, Win32ServiceStatus* lpServiceStatus) noexcept {
    if (!hService || !lpServiceStatus) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_QUERY_STATUS;
    req.handle = reinterpret_cast<uint64_t>(hService);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    advScmCopyStatus28(req.status, *lpServiceStatus);
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t QueryServiceStatusEx(
    void* hService, uint32_t InfoLevel, uint8_t* lpBuffer, uint32_t cbBufSize, uint32_t* pcbBytesNeeded
) noexcept {
    if (InfoLevel != 0u || !pcbBytesNeeded) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    *pcbBytesNeeded = sizeof(micant::abi::MicaServiceStatusProcess);
    if (!lpBuffer || cbBufSize < sizeof(micant::abi::MicaServiceStatusProcess)) {
        AdvSetLastError(WIN_ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_QUERY_STATUS;
    req.handle = reinterpret_cast<uint64_t>(hService);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    const auto* src = reinterpret_cast<const uint8_t*>(&req.status);
    for (size_t i = 0u; i < sizeof(req.status); ++i) lpBuffer[i] = src[i];
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t QueryServiceConfigW(
    void* hService, Win32QueryServiceConfigW* lpServiceConfig, uint32_t cbBufSize, uint32_t* pcbBytesNeeded
) noexcept {
    if (!hService || !pcbBytesNeeded) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_QUERY_CONFIG;
    req.handle = reinterpret_cast<uint64_t>(hService);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    size_t binLen  = advScmLenA(req.binaryPath);
    size_t dispLen = advScmLenA(req.displayName);
    uint32_t needed = static_cast<uint32_t>(sizeof(Win32QueryServiceConfigW) + (binLen + 1u + dispLen + 1u + 12u) * 2u);
    *pcbBytesNeeded = needed;
    if (!lpServiceConfig || cbBufSize < needed) {
        AdvSetLastError(WIN_ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    auto* raw = reinterpret_cast<uint8_t*>(lpServiceConfig);
    for (uint32_t i = 0u; i < needed; ++i) raw[i] = 0u;
    auto* strPtr = reinterpret_cast<wchar_t*>(raw + sizeof(Win32QueryServiceConfigW));
    wchar_t* binW = strPtr;
    for (size_t i = 0u; i <= binLen; ++i) binW[i] = static_cast<wchar_t>(static_cast<uint8_t>(req.binaryPath[i]));
    strPtr += binLen + 1u;
    wchar_t* dispW = strPtr;
    for (size_t i = 0u; i <= dispLen; ++i) dispW[i] = static_cast<wchar_t>(static_cast<uint8_t>(req.displayName[i]));
    strPtr += dispLen + 1u;
    wchar_t* emptyW = strPtr;
    emptyW[0] = L'\0';

    lpServiceConfig->dwServiceType      = req.param1;
    lpServiceConfig->dwStartType        = req.param2;
    lpServiceConfig->dwErrorControl     = req.param3;
    lpServiceConfig->lpBinaryPathName   = binW;
    lpServiceConfig->lpLoadOrderGroup   = emptyW;
    lpServiceConfig->dwTagId            = 0u;
    lpServiceConfig->lpDependencies     = emptyW;
    lpServiceConfig->lpServiceStartName = emptyW;
    lpServiceConfig->lpDisplayName      = dispW;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t ChangeServiceConfigW(
    void* hService, uint32_t dwServiceType, uint32_t dwStartType, uint32_t dwErrorControl,
    const wchar_t* lpBinaryPathName, const wchar_t* /*lpLoadOrderGroup*/, uint32_t* /*lpdwTagId*/,
    const wchar_t* /*lpDependencies*/, const wchar_t* /*lpServiceStartName*/,
    const wchar_t* /*lpPassword*/, const wchar_t* lpDisplayName
) noexcept {
    if (!hService) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaScmOpReq req{};
    req.op     = micant::abi::MICA_SCM_OP_CHANGE_CONFIG;
    req.handle = reinterpret_cast<uint64_t>(hService);
    req.param1 = dwServiceType;
    req.param2 = dwStartType;
    req.param3 = dwErrorControl;
    if (lpDisplayName) advScmCopyWToA(req.displayName, sizeof(req.displayName), lpDisplayName);
    if (lpBinaryPathName) advScmCopyWToA(req.binaryPath, sizeof(req.binaryPath), lpBinaryPathName);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t EnumServicesStatusExW(
    void* hSCManager, uint32_t InfoLevel, uint32_t dwServiceType, uint32_t dwServiceState,
    uint8_t* lpServices, uint32_t cbBufSize, uint32_t* pcbBytesNeeded,
    uint32_t* lpServicesReturned, uint32_t* lpResumeHandle, const wchar_t* /*pszGroupName*/
) noexcept {
    if (!hSCManager || InfoLevel != 0u || !pcbBytesNeeded || !lpServicesReturned) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    *lpServicesReturned = 0u;
    if (lpResumeHandle) *lpResumeHandle = 0u;

    static micant::abi::MicaScmServiceRecord s_recs[32]{};
    micant::abi::MicaScmOpReq req{};
    req.op           = micant::abi::MICA_SCM_OP_ENUM_SERVICES_EX;
    req.handle       = reinterpret_cast<uint64_t>(hSCManager);
    req.param0       = dwServiceType;
    req.param1       = dwServiceState;
    req.userBufVa    = reinterpret_cast<uint64_t>(s_recs);
    req.userBufBytes = sizeof(s_recs);
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    uint32_t count = (req.outCount <= 32u) ? req.outCount : 32u;
    uint32_t strBytes = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        strBytes += static_cast<uint32_t>((advScmLenA(s_recs[i].serviceName) + 1u + advScmLenA(s_recs[i].displayName) + 1u) * 2u);
    }
    uint32_t needed = count * static_cast<uint32_t>(sizeof(Win32EnumServiceStatusProcessW)) + strBytes;
    if (!lpServices || cbBufSize < needed) {
        *pcbBytesNeeded = needed;
        AdvSetLastError(234u); // ERROR_MORE_DATA
        return 0;
    }
    auto* arr = reinterpret_cast<Win32EnumServiceStatusProcessW*>(lpServices);
    auto* strOut = reinterpret_cast<wchar_t*>(lpServices + count * sizeof(Win32EnumServiceStatusProcessW));
    for (uint32_t i = 0u; i < count; ++i) {
        arr[i].lpServiceName = strOut;
        size_t sn = advScmLenA(s_recs[i].serviceName);
        for (size_t k = 0u; k <= sn; ++k) strOut[k] = static_cast<wchar_t>(static_cast<uint8_t>(s_recs[i].serviceName[k]));
        strOut += sn + 1u;

        arr[i].lpDisplayName = strOut;
        size_t dn = advScmLenA(s_recs[i].displayName);
        for (size_t k = 0u; k <= dn; ++k) strOut[k] = static_cast<wchar_t>(static_cast<uint8_t>(s_recs[i].displayName[k]));
        strOut += dn + 1u;

        arr[i].ServiceStatusProcess = s_recs[i].status;
        arr[i].pad0 = 0u;
    }
    *pcbBytesNeeded     = 0u;
    *lpServicesReturned = count;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) void* RegisterServiceCtrlHandlerExW(
    const wchar_t* lpServiceName, void* /*lpHandlerProc*/, void* /*lpContext*/
) noexcept {
    void* hScm = OpenSCManagerW(nullptr, nullptr, 0x000F003Fu);
    if (!hScm) return nullptr;
    void* hSvc = OpenServiceW(hScm, lpServiceName, 0x000F01FFu);
    (void)CloseServiceHandle(hScm);
    return hSvc;
}

__declspec(dllexport) int32_t SetServiceStatus(void* hServiceStatus, const Win32ServiceStatus* lpServiceStatus) noexcept {
    if (!hServiceStatus || !lpServiceStatus) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    micant::abi::MicaScmOpReq req{};
    req.op                               = micant::abi::MICA_SCM_OP_SET_STATUS;
    req.handle                           = reinterpret_cast<uint64_t>(hServiceStatus);
    req.status.dwServiceType             = lpServiceStatus->dwServiceType;
    req.status.dwCurrentState            = lpServiceStatus->dwCurrentState;
    req.status.dwControlsAccepted        = lpServiceStatus->dwControlsAccepted;
    req.status.dwWin32ExitCode           = lpServiceStatus->dwWin32ExitCode;
    req.status.dwServiceSpecificExitCode = lpServiceStatus->dwServiceSpecificExitCode;
    req.status.dwCheckPoint              = lpServiceStatus->dwCheckPoint;
    req.status.dwWaitHint                = lpServiceStatus->dwWaitHint;
    uint64_t st = NtScmOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

// ============================================================================
// 4. Milestone 62: Authentic Windows NT Event Tracing for Windows (ETW) APIs
//    ZERO direct syscalls — strictly IAT into ntdll.dll!NtEtwOpMica!
// ============================================================================

struct AdvEtwConsumerSlot {
    bool     inUse{false};
    uint32_t sessionId{0};
    uint32_t cursorSeq{0};
    char     sessionName[64]{};
    void (*eventCallback)(const micant::abi::MicaEtwEventRecord* ev, void* ctx) noexcept {nullptr};
    void*    userCtx{nullptr};
};

static AdvEtwConsumerSlot s_etwConsumers[8]{};

static void advWideToAscii(char* dst, size_t cap, const wchar_t* src) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) {
            dst[i] = static_cast<char>(src[i] & 0x7Fu);
            ++i;
        }
    }
    dst[i] = '\0';
}

static void advAsciiCopy(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

__declspec(dllexport) uint32_t StartTraceA(uint64_t* traceHandle, const char* instanceName, void* /*properties*/) noexcept {
    if (!traceHandle || !instanceName || !instanceName[0]) return WIN_ERROR_INVALID_PARAM;
    micant::abi::MicaEtwOpReq req{};
    req.op = micant::abi::MICA_ETW_OP_START_TRACE;
    advAsciiCopy(req.name, sizeof(req.name), instanceName);
    uint64_t st = NtEtwOpMica(&req);
    if (!NtOk(st)) return AdvNtStatusToWin32(st);
    *traceHandle = req.handleOrReg;
    return WIN_ERROR_SUCCESS;
}

__declspec(dllexport) uint32_t StartTraceW(uint64_t* traceHandle, const wchar_t* instanceName, void* properties) noexcept {
    if (!traceHandle || !instanceName || !instanceName[0]) return WIN_ERROR_INVALID_PARAM;
    char ascii[64]{};
    advWideToAscii(ascii, sizeof(ascii), instanceName);
    return StartTraceA(traceHandle, ascii, properties);
}

__declspec(dllexport) uint32_t ControlTraceA(
    uint64_t traceHandle,
    const char* instanceName,
    micant::abi::MicaEtwSessionInfo* outInfo,
    uint32_t controlCode
) noexcept {
    micant::abi::MicaEtwOpReq req{};
    // controlCode: 0 = EVENT_TRACE_CONTROL_QUERY, 1 = EVENT_TRACE_CONTROL_STOP
    req.op        = (controlCode == 1u) ? micant::abi::MICA_ETW_OP_STOP_TRACE : micant::abi::MICA_ETW_OP_QUERY_TRACE;
    req.sessionId = static_cast<uint32_t>(traceHandle);
    if (instanceName) advAsciiCopy(req.name, sizeof(req.name), instanceName);
    if (outInfo && controlCode == 0u) {
        req.userBufVa  = reinterpret_cast<uint64_t>(outInfo);
        req.userBufLen = sizeof(micant::abi::MicaEtwSessionInfo);
    }
    uint64_t st = NtEtwOpMica(&req);
    return NtOk(st) ? WIN_ERROR_SUCCESS : AdvNtStatusToWin32(st);
}

__declspec(dllexport) uint32_t ControlTraceW(
    uint64_t traceHandle,
    const wchar_t* instanceName,
    micant::abi::MicaEtwSessionInfo* outInfo,
    uint32_t controlCode
) noexcept {
    char ascii[64]{};
    if (instanceName) advWideToAscii(ascii, sizeof(ascii), instanceName);
    return ControlTraceA(traceHandle, instanceName ? ascii : nullptr, outInfo, controlCode);
}

__declspec(dllexport) uint32_t QueryAllTracesW(
    micant::abi::MicaEtwSessionInfo* outArray,
    uint32_t arrayCount,
    uint32_t* outSessionCount
) noexcept {
    if (!outArray || arrayCount == 0u || !outSessionCount) return WIN_ERROR_INVALID_PARAM;
    micant::abi::MicaEtwOpReq req{};
    req.op         = micant::abi::MICA_ETW_OP_QUERY_ALL_TRACES;
    req.userBufVa  = reinterpret_cast<uint64_t>(outArray);
    req.userBufLen = arrayCount * static_cast<uint32_t>(sizeof(micant::abi::MicaEtwSessionInfo));
    uint64_t st = NtEtwOpMica(&req);
    if (!NtOk(st)) return AdvNtStatusToWin32(st);
    *outSessionCount = req.outCount;
    return WIN_ERROR_SUCCESS;
}

__declspec(dllexport) uint32_t EnableTraceEx2(
    uint64_t traceHandle,
    const micant::abi::MicaGuid* providerId,
    uint32_t controlCode,
    uint8_t level,
    uint64_t matchAnyKeyword,
    uint64_t /*matchAllKeyword*/,
    uint32_t /*timeout*/,
    void* /*enableParams*/
) noexcept {
    if (!providerId) return WIN_ERROR_INVALID_PARAM;
    micant::abi::MicaEtwOpReq req{};
    req.op              = micant::abi::MICA_ETW_OP_ENABLE_PROVIDER;
    req.sessionId       = static_cast<uint32_t>(traceHandle);
    req.providerGuid    = *providerId;
    req.controlCode     = controlCode;
    req.level           = level;
    req.matchAnyKeyword = matchAnyKeyword;
    uint64_t st = NtEtwOpMica(&req);
    return NtOk(st) ? WIN_ERROR_SUCCESS : AdvNtStatusToWin32(st);
}

__declspec(dllexport) uint32_t EventRegister(
    const micant::abi::MicaGuid* providerId,
    void* /*enableCallback*/,
    void* /*callbackContext*/,
    uint64_t* outRegHandle
) noexcept {
    if (!providerId || !outRegHandle) return WIN_ERROR_INVALID_PARAM;
    micant::abi::MicaEtwOpReq req{};
    req.op           = micant::abi::MICA_ETW_OP_REGISTER_PROVIDER;
    req.providerGuid = *providerId;
    uint64_t st = NtEtwOpMica(&req);
    if (!NtOk(st)) return AdvNtStatusToWin32(st);
    *outRegHandle = req.handleOrReg;
    return WIN_ERROR_SUCCESS;
}

__declspec(dllexport) uint32_t EventUnregister(uint64_t regHandle) noexcept {
    micant::abi::MicaEtwOpReq req{};
    req.op          = micant::abi::MICA_ETW_OP_UNREGISTER_PROVIDER;
    req.handleOrReg = regHandle;
    uint64_t st = NtEtwOpMica(&req);
    return NtOk(st) ? WIN_ERROR_SUCCESS : AdvNtStatusToWin32(st);
}

__declspec(dllexport) uint32_t EventWrite(
    uint64_t regHandle,
    const micant::abi::MicaEtwEventDescriptor* eventDescriptor,
    const void* payload,
    uint32_t payloadLen
) noexcept {
    if (!eventDescriptor) return WIN_ERROR_INVALID_PARAM;
    micant::abi::MicaEtwOpReq req{};
    req.op          = micant::abi::MICA_ETW_OP_WRITE_EVENT;
    req.handleOrReg = regHandle;
    req.desc        = *eventDescriptor;
    req.userBufVa   = reinterpret_cast<uint64_t>(payload);
    req.userBufLen  = payloadLen;
    uint64_t st = NtEtwOpMica(&req);
    return NtOk(st) ? WIN_ERROR_SUCCESS : AdvNtStatusToWin32(st);
}

__declspec(dllexport) uint32_t EventWriteString(
    uint64_t regHandle,
    uint8_t level,
    uint64_t keyword,
    const char* messageAscii
) noexcept {
    if (!messageAscii) return WIN_ERROR_INVALID_PARAM;
    uint32_t len = 0u;
    while (messageAscii[len] && len < 71u) ++len;
    micant::abi::MicaEtwEventDescriptor desc{};
    desc.id      = 0xFF01u;
    desc.version = 1u;
    desc.level   = level;
    desc.keyword = keyword;
    return EventWrite(regHandle, &desc, messageAscii, len + 1u);
}

using MicaEtwRecordCallbackFn = void (*)(const micant::abi::MicaEtwEventRecord* ev, void* ctx) noexcept;

__declspec(dllexport) uint64_t OpenTraceW(
    const wchar_t* sessionNameW,
    MicaEtwRecordCallbackFn callback,
    void* userContext
) noexcept {
    if (!sessionNameW || !callback) return ~0ULL;
    for (size_t i = 0; i < 8; ++i) {
        if (!s_etwConsumers[i].inUse) {
            auto& c = s_etwConsumers[i];
            c.inUse         = true;
            c.sessionId     = 0u;
            c.cursorSeq     = 0u;
            c.eventCallback = callback;
            c.userCtx       = userContext;
            advWideToAscii(c.sessionName, sizeof(c.sessionName), sessionNameW);
            return 0x54520000ULL | static_cast<uint64_t>(i + 1u);
        }
    }
    return ~0ULL;
}

__declspec(dllexport) uint32_t ProcessTrace(uint64_t traceConsumerHandle, uint32_t* outEventsProcessed) noexcept {
    if ((traceConsumerHandle & 0xFFFF0000ULL) != 0x54520000ULL) return WIN_ERROR_INVALID_HANDLE;
    size_t idx = static_cast<size_t>((traceConsumerHandle & 0xFFFFu) - 1u);
    if (idx >= 8 || !s_etwConsumers[idx].inUse || !s_etwConsumers[idx].eventCallback) return WIN_ERROR_INVALID_HANDLE;

    auto& c = s_etwConsumers[idx];
    micant::abi::MicaEtwEventRecord batch[64]{};
    micant::abi::MicaEtwOpReq req{};
    req.op         = micant::abi::MICA_ETW_OP_READ_EVENTS;
    req.sessionId  = c.sessionId;
    req.cursorSeq  = c.cursorSeq;
    req.userBufVa  = reinterpret_cast<uint64_t>(batch);
    req.userBufLen = sizeof(batch);
    advAsciiCopy(req.name, sizeof(req.name), c.sessionName);

    uint64_t st = NtEtwOpMica(&req);
    if (!NtOk(st)) return AdvNtStatusToWin32(st);
    c.cursorSeq = req.cursorSeq;
    for (uint32_t i = 0; i < req.outCount && i < 64u; ++i) {
        c.eventCallback(&batch[i], c.userCtx);
    }
    if (outEventsProcessed) *outEventsProcessed = req.outCount;
    return WIN_ERROR_SUCCESS;
}

__declspec(dllexport) uint32_t CloseTrace(uint64_t traceConsumerHandle) noexcept {
    if ((traceConsumerHandle & 0xFFFF0000ULL) != 0x54520000ULL) return WIN_ERROR_INVALID_HANDLE;
    size_t idx = static_cast<size_t>((traceConsumerHandle & 0xFFFFu) - 1u);
    if (idx >= 8 || !s_etwConsumers[idx].inUse) return WIN_ERROR_INVALID_HANDLE;
    s_etwConsumers[idx].inUse = false;
    s_etwConsumers[idx].eventCallback = nullptr;
    s_etwConsumers[idx].userCtx = nullptr;
    return WIN_ERROR_SUCCESS;
}

__declspec(dllexport) uint32_t QueryEtwTelemetryMica(micant::abi::MicaEtwTelemetry* outTel) noexcept {
    if (!outTel) return WIN_ERROR_INVALID_PARAM;
    micant::abi::MicaEtwOpReq req{};
    req.op         = micant::abi::MICA_ETW_OP_QUERY_TELEMETRY;
    req.userBufVa  = reinterpret_cast<uint64_t>(outTel);
    req.userBufLen = sizeof(micant::abi::MicaEtwTelemetry);
    uint64_t st = NtEtwOpMica(&req);
    return NtOk(st) ? WIN_ERROR_SUCCESS : AdvNtStatusToWin32(st);
}

// Milestone 69: Authentic GetUserNameA/W backed by live caller Security Token SID!
static const char* AdvResolveCallerUserName() noexcept {
    void* hTok = nullptr;
    if (NtOk(NtOpenProcessToken(reinterpret_cast<void*>(-1), micant::abi::MICA_TOKEN_QUERY, &hTok)) && hTok) {
        micant::abi::MicaTokenSnapshot snap{};
        uint32_t retLen = 0u;
        uint64_t qst = NtQueryInformationToken(
            hTok, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &snap, static_cast<uint32_t>(sizeof(snap)), &retLen);
        (void)NtClose(hTok);
        if (NtOk(qst) && snap.userSid.subAuthorityCount > 0u) {
            uint32_t rid = snap.userSid.subAuthority[snap.userSid.subAuthorityCount - 1u];
            if (rid == 18u) return "SYSTEM";
            if (rid == 500u) return "Administrator";
            if (rid == 1001u) return "Daniel";
        }
    }
    return "SYSTEM";
}

__declspec(dllexport) int32_t GetUserNameA(char* lpBuffer, uint32_t* pcbBuffer) noexcept {
    if (!pcbBuffer) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    const char* name = AdvResolveCallerUserName();
    uint32_t len = 0u;
    while (name[len]) ++len;
    uint32_t needed = len + 1u;
    if (!lpBuffer || *pcbBuffer < needed) {
        *pcbBuffer = needed;
        AdvSetLastError(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = name[i];
    *pcbBuffer = needed;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t GetUserNameW(wchar_t* lpBuffer, uint32_t* pcbBuffer) noexcept {
    if (!pcbBuffer) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    const char* name = AdvResolveCallerUserName();
    uint32_t len = 0u;
    while (name[len]) ++len;
    uint32_t needed = len + 1u;
    if (!lpBuffer || *pcbBuffer < needed) {
        *pcbBuffer = needed;
        AdvSetLastError(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = static_cast<wchar_t>(static_cast<uint8_t>(name[i]));
    *pcbBuffer = needed;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

// ============================================================================
// Milestone 72: Authentic Win32 Classic Event Log APIs (advapi32.dll)
//               ZERO direct syscalls (IAT -> ntdll.dll!NtEventLogOpMica SSN 0x101!)
// ============================================================================

struct Win32EventLogRecord {
    uint32_t Length;
    uint32_t Reserved;            // 0x654C664C ('LfLe')
    uint32_t RecordNumber;
    uint32_t TimeGenerated;
    uint32_t TimeWritten;
    uint32_t EventID;
    uint16_t EventType;
    uint16_t NumStrings;
    uint16_t EventCategory;
    uint16_t ReservedFlags;
    uint32_t ClosingRecordNumber;
    uint32_t StringOffset;
    uint32_t UserSidLength;
    uint32_t UserSidOffset;
    uint32_t DataLength;
    uint32_t DataOffset;
};
static_assert(sizeof(Win32EventLogRecord) == 56);

static uint32_t advPackEventLogRecord(
    const micant::abi::MicaEventLogRecord& src,
    bool wide,
    uint8_t* dst,
    uint32_t cap
) noexcept {
    size_t srcLen  = advScmLenA(src.sourceName) + 1u;
    size_t compLen = advScmLenA(src.computerName) + 1u;
    size_t msgLen  = advScmLenA(src.message) + 1u;
    uint32_t charSz = wide ? 2u : 1u;
    uint32_t hdrSz  = static_cast<uint32_t>(sizeof(Win32EventLogRecord));
    uint32_t strOff = hdrSz + static_cast<uint32_t>((srcLen + compLen) * charSz);
    uint32_t datOff = strOff + static_cast<uint32_t>(msgLen * charSz);
    uint32_t rawSz  = src.rawDataLen;
    uint32_t unaligned = datOff + rawSz + 4u; // trailing 4-byte Length footer
    uint32_t totalLen  = (unaligned + 3u) & ~3u;
    if (!dst || cap < totalLen) return totalLen;

    for (uint32_t i = 0u; i < totalLen; ++i) dst[i] = 0u;
    auto* r = reinterpret_cast<Win32EventLogRecord*>(dst);
    r->Length              = totalLen;
    r->Reserved            = micant::abi::MICA_EVENTLOG_RECORD_MAGIC;
    r->RecordNumber        = src.recordNumber;
    r->TimeGenerated       = src.timeGenerated;
    r->TimeWritten         = src.timeWritten;
    r->EventID             = src.eventId;
    r->EventType           = src.eventType;
    r->NumStrings          = src.numStrings ? src.numStrings : 1u;
    r->EventCategory       = src.eventCategory;
    r->ReservedFlags       = 0u;
    r->ClosingRecordNumber = 0u;
    r->StringOffset        = strOff;
    r->UserSidLength       = 0u;
    r->UserSidOffset       = strOff;
    r->DataLength          = rawSz;
    r->DataOffset          = datOff;

    uint32_t pos = hdrSz;
    auto writeStr = [&](const char* s, size_t nWithNul) noexcept {
        if (wide) {
            auto* w = reinterpret_cast<uint16_t*>(dst + pos);
            for (size_t i = 0u; i < nWithNul; ++i) w[i] = static_cast<uint16_t>(static_cast<uint8_t>(s[i]));
            pos += static_cast<uint32_t>(nWithNul * 2u);
        } else {
            for (size_t i = 0u; i < nWithNul; ++i) dst[pos + i] = static_cast<uint8_t>(s[i]);
            pos += static_cast<uint32_t>(nWithNul);
        }
    };
    writeStr(src.sourceName, srcLen);
    writeStr(src.computerName, compLen);
    writeStr(src.message, msgLen);
    for (uint32_t i = 0u; i < rawSz; ++i) dst[datOff + i] = src.rawData[i];
    *reinterpret_cast<uint32_t*>(dst + totalLen - 4u) = totalLen;
    return totalLen;
}

__declspec(dllexport) void* OpenEventLogW(const wchar_t* /*lpUNCServerName*/, const wchar_t* lpSourceName) noexcept {
    if (!lpSourceName || !lpSourceName[0]) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return nullptr; }
    micant::abi::MicaEventLogOpReq req{};
    req.op = micant::abi::MICA_EVTLOG_OP_OPEN_LOG;
    advScmCopyWToA(req.channelName, sizeof(req.channelName), lpSourceName);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) void* OpenEventLogA(const char* /*lpUNCServerName*/, const char* lpSourceName) noexcept {
    if (!lpSourceName || !lpSourceName[0]) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return nullptr; }
    micant::abi::MicaEventLogOpReq req{};
    req.op = micant::abi::MICA_EVTLOG_OP_OPEN_LOG;
    advScmCopyAToA(req.channelName, sizeof(req.channelName), lpSourceName);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) void* RegisterEventSourceW(const wchar_t* /*lpUNCServerName*/, const wchar_t* lpSourceName) noexcept {
    if (!lpSourceName || !lpSourceName[0]) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return nullptr; }
    micant::abi::MicaEventLogOpReq req{};
    req.op = micant::abi::MICA_EVTLOG_OP_REGISTER_SOURCE;
    advScmCopyWToA(req.sourceName, sizeof(req.sourceName), lpSourceName);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) void* RegisterEventSourceA(const char* /*lpUNCServerName*/, const char* lpSourceName) noexcept {
    if (!lpSourceName || !lpSourceName[0]) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return nullptr; }
    micant::abi::MicaEventLogOpReq req{};
    req.op = micant::abi::MICA_EVTLOG_OP_REGISTER_SOURCE;
    advScmCopyAToA(req.sourceName, sizeof(req.sourceName), lpSourceName);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st) || req.outHandle == 0ULL) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return nullptr;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return reinterpret_cast<void*>(req.outHandle);
}

__declspec(dllexport) int32_t CloseEventLog(void* hEventLog) noexcept {
    if (!hEventLog) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaEventLogOpReq req{};
    req.op     = micant::abi::MICA_EVTLOG_OP_CLOSE_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hEventLog);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t DeregisterEventSource(void* hEventLog) noexcept {
    return CloseEventLog(hEventLog);
}

__declspec(dllexport) int32_t ReportEventW(
    void* hEventLog, uint16_t wType, uint16_t wCategory, uint32_t dwEventID,
    void* /*lpUserSid*/, uint16_t wNumStrings, uint32_t dwDataSize,
    const wchar_t** lpStrings, void* lpRawData
) noexcept {
    if (!hEventLog) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaEventLogRecord rec{};
    rec.eventId       = dwEventID;
    rec.eventType     = wType;
    rec.eventCategory = wCategory;
    rec.numStrings    = wNumStrings;
    size_t pos = 0u;
    if (lpStrings && wNumStrings > 0u) {
        for (uint16_t s = 0u; s < wNumStrings && pos + 2u < sizeof(rec.message); ++s) {
            if (s > 0u && pos + 2u < sizeof(rec.message)) rec.message[pos++] = ' ';
            const wchar_t* str = lpStrings[s];
            if (str) {
                for (size_t i = 0u; str[i] && pos + 1u < sizeof(rec.message); ++i) {
                    rec.message[pos++] = static_cast<char>(str[i] & 0x7Fu);
                }
            }
        }
    }
    rec.message[pos] = '\0';
    uint16_t rLen = (dwDataSize > sizeof(rec.rawData)) ? static_cast<uint16_t>(sizeof(rec.rawData)) : static_cast<uint16_t>(dwDataSize);
    rec.rawDataLen = rLen;
    if (lpRawData && rLen > 0u) {
        const auto* src = static_cast<const uint8_t*>(lpRawData);
        for (uint16_t i = 0u; i < rLen; ++i) rec.rawData[i] = src[i];
    }

    micant::abi::MicaEventLogOpReq req{};
    req.op           = micant::abi::MICA_EVTLOG_OP_REPORT_EVENT;
    req.handle       = reinterpret_cast<uint64_t>(hEventLog);
    req.userBufVa    = reinterpret_cast<uint64_t>(&rec);
    req.userBufBytes = sizeof(rec);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t ReportEventA(
    void* hEventLog, uint16_t wType, uint16_t wCategory, uint32_t dwEventID,
    void* /*lpUserSid*/, uint16_t wNumStrings, uint32_t dwDataSize,
    const char** lpStrings, void* lpRawData
) noexcept {
    if (!hEventLog) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaEventLogRecord rec{};
    rec.eventId       = dwEventID;
    rec.eventType     = wType;
    rec.eventCategory = wCategory;
    rec.numStrings    = wNumStrings;
    size_t pos = 0u;
    if (lpStrings && wNumStrings > 0u) {
        for (uint16_t s = 0u; s < wNumStrings && pos + 2u < sizeof(rec.message); ++s) {
            if (s > 0u && pos + 2u < sizeof(rec.message)) rec.message[pos++] = ' ';
            const char* str = lpStrings[s];
            if (str) {
                for (size_t i = 0u; str[i] && pos + 1u < sizeof(rec.message); ++i) {
                    rec.message[pos++] = str[i];
                }
            }
        }
    }
    rec.message[pos] = '\0';
    uint16_t rLen = (dwDataSize > sizeof(rec.rawData)) ? static_cast<uint16_t>(sizeof(rec.rawData)) : static_cast<uint16_t>(dwDataSize);
    rec.rawDataLen = rLen;
    if (lpRawData && rLen > 0u) {
        const auto* src = static_cast<const uint8_t*>(lpRawData);
        for (uint16_t i = 0u; i < rLen; ++i) rec.rawData[i] = src[i];
    }

    micant::abi::MicaEventLogOpReq req{};
    req.op           = micant::abi::MICA_EVTLOG_OP_REPORT_EVENT;
    req.handle       = reinterpret_cast<uint64_t>(hEventLog);
    req.userBufVa    = reinterpret_cast<uint64_t>(&rec);
    req.userBufBytes = sizeof(rec);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

static int32_t advReadEventLogCommon(
    void* hEventLog, uint32_t dwReadFlags, uint32_t dwRecordOffset,
    void* lpBuffer, uint32_t nNumberOfBytesToRead,
    uint32_t* pnBytesRead, uint32_t* pnMinNumberOfBytesNeeded, bool wide
) noexcept {
    if (!hEventLog) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    if (!pnBytesRead || !pnMinNumberOfBytesNeeded) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    *pnBytesRead = 0u;
    *pnMinNumberOfBytesNeeded = 0u;

    micant::abi::MicaEventLogRecord recs[8]{};
    micant::abi::MicaEventLogOpReq req{};
    req.op           = micant::abi::MICA_EVTLOG_OP_READ_EVENT;
    req.handle       = reinterpret_cast<uint64_t>(hEventLog);
    req.param0       = dwReadFlags;
    req.param1       = dwRecordOffset;
    req.param2       = 1u; // Read 1 record first to guarantee exact ERROR_INSUFFICIENT_BUFFER without dropping records!
    if (lpBuffer && nNumberOfBytesToRead >= 512u) {
        req.param2 = (nNumberOfBytesToRead >= 4096u) ? 8u : (nNumberOfBytesToRead / 512u);
        if (req.param2 == 0u) req.param2 = 1u;
    }
    req.userBufVa    = reinterpret_cast<uint64_t>(recs);
    req.userBufBytes = sizeof(recs);

    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st)) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st));
        return 0;
    }
    if (req.outCount == 0u) {
        AdvSetLastError(req.outWin32Error ? req.outWin32Error : 38u /*ERROR_HANDLE_EOF*/);
        return 0;
    }

    uint32_t firstNeed = advPackEventLogRecord(recs[0], wide, nullptr, 0u);
    if (!lpBuffer || nNumberOfBytesToRead < firstNeed) {
        *pnMinNumberOfBytesNeeded = firstNeed;
        // Rewind seek cursor back onto recs[0] so caller's retry reads the exact same record!
        micant::abi::MicaEventLogOpReq rewindReq{};
        rewindReq.op           = micant::abi::MICA_EVTLOG_OP_READ_EVENT;
        rewindReq.handle       = reinterpret_cast<uint64_t>(hEventLog);
        rewindReq.param0       = micant::abi::MICA_EVENTLOG_SEEK_READ |
                                 ((dwReadFlags & micant::abi::MICA_EVENTLOG_BACKWARDS_READ)
                                     ? micant::abi::MICA_EVENTLOG_BACKWARDS_READ
                                     : micant::abi::MICA_EVENTLOG_FORWARDS_READ);
        rewindReq.param1       = recs[0].recordNumber;
        rewindReq.param2       = 0u;
        (void)NtEventLogOpMica(&rewindReq, sizeof(rewindReq));
        AdvSetLastError(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }

    auto* out = static_cast<uint8_t*>(lpBuffer);
    uint32_t used = 0u;
    for (uint32_t i = 0u; i < req.outCount; ++i) {
        uint32_t need = advPackEventLogRecord(recs[i], wide, nullptr, 0u);
        if (used + need > nNumberOfBytesToRead) break;
        (void)advPackEventLogRecord(recs[i], wide, out + used, nNumberOfBytesToRead - used);
        used += need;
    }
    *pnBytesRead = used;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t ReadEventLogW(
    void* hEventLog, uint32_t dwReadFlags, uint32_t dwRecordOffset,
    void* lpBuffer, uint32_t nNumberOfBytesToRead,
    uint32_t* pnBytesRead, uint32_t* pnMinNumberOfBytesNeeded
) noexcept {
    return advReadEventLogCommon(hEventLog, dwReadFlags, dwRecordOffset, lpBuffer, nNumberOfBytesToRead,
                                 pnBytesRead, pnMinNumberOfBytesNeeded, true);
}

__declspec(dllexport) int32_t ReadEventLogA(
    void* hEventLog, uint32_t dwReadFlags, uint32_t dwRecordOffset,
    void* lpBuffer, uint32_t nNumberOfBytesToRead,
    uint32_t* pnBytesRead, uint32_t* pnMinNumberOfBytesNeeded
) noexcept {
    return advReadEventLogCommon(hEventLog, dwReadFlags, dwRecordOffset, lpBuffer, nNumberOfBytesToRead,
                                 pnBytesRead, pnMinNumberOfBytesNeeded, false);
}

__declspec(dllexport) int32_t GetNumberOfEventLogRecords(void* hEventLog, uint32_t* NumberOfRecords) noexcept {
    if (!hEventLog || !NumberOfRecords) { AdvSetLastError(hEventLog ? WIN_ERROR_INVALID_PARAM : WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaEventLogOpReq req{};
    req.op     = micant::abi::MICA_EVTLOG_OP_QUERY_INFO;
    req.handle = reinterpret_cast<uint64_t>(hEventLog);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st)) { AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st)); return 0; }
    *NumberOfRecords = req.outCount;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t GetOldestEventLogRecord(void* hEventLog, uint32_t* OldestRecord) noexcept {
    if (!hEventLog || !OldestRecord) { AdvSetLastError(hEventLog ? WIN_ERROR_INVALID_PARAM : WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaEventLogOpReq req{};
    req.op     = micant::abi::MICA_EVTLOG_OP_QUERY_INFO;
    req.handle = reinterpret_cast<uint64_t>(hEventLog);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st)) { AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st)); return 0; }
    *OldestRecord = req.outOldest;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t ClearEventLogW(void* hEventLog, const wchar_t* /*lpBackupFileName*/) noexcept {
    if (!hEventLog) { AdvSetLastError(WIN_ERROR_INVALID_HANDLE); return 0; }
    micant::abi::MicaEventLogOpReq req{};
    req.op     = micant::abi::MICA_EVTLOG_OP_CLEAR_LOG;
    req.handle = reinterpret_cast<uint64_t>(hEventLog);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (!NtOk(st)) { AdvSetLastError(req.outWin32Error ? req.outWin32Error : AdvNtStatusToWin32(st)); return 0; }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t ClearEventLogA(void* hEventLog, const char* /*lpBackupFileName*/) noexcept {
    return ClearEventLogW(hEventLog, nullptr);
}

// ============================================================================
// Milestone 146: Retail Win32 CSPRNG, Privilege Lookup & File Security APIs
// ============================================================================

static bool AdvWstrEqIgnoreCase(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        wchar_t ca = (*a >= L'A' && *a <= L'Z') ? static_cast<wchar_t>(*a + 32) : *a;
        wchar_t cb = (*b >= L'A' && *b <= L'Z') ? static_cast<wchar_t>(*b + 32) : *b;
        if (ca != cb) return false;
        ++a;
        ++b;
    }
    return *a == L'\0' && *b == L'\0';
}

// RtlGenRandom (exported as SystemFunction036 in advapi32.dll) -> Ring-0 ChaCha20 CSPRNG
__declspec(dllexport) uint8_t SystemFunction036(void* RandomBuffer, uint32_t RandomBufferLength) noexcept {
    if (RandomBufferLength == 0u) return 1u;
    if (!RandomBuffer) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0u;
    }
    uint64_t st = NtGenRandom(RandomBuffer, RandomBufferLength);
    if (!NtOk(st)) {
        AdvSetLastError(AdvNtStatusToWin32(st));
        return 0u;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1u;
}

__declspec(dllexport) int32_t LookupPrivilegeValueW(
    const wchar_t* /*lpSystemName*/,
    const wchar_t* lpName,
    micant::abi::MicaLuid* lpLuid
) noexcept {
    if (!lpName || !lpLuid) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    struct PrivMapEntry {
        const wchar_t* name;
        uint32_t       lowPart;
    };
    static constexpr PrivMapEntry kMap[] = {
        { L"SeCreateTokenPrivilege",          2u  },
        { L"SeAssignPrimaryTokenPrivilege",   3u  },
        { L"SeLockMemoryPrivilege",           4u  },
        { L"SeIncreaseQuotaPrivilege",        5u  },
        { L"SeTcbPrivilege",                  7u  },
        { L"SeSecurityPrivilege",             8u  },
        { L"SeTakeOwnershipPrivilege",        9u  },
        { L"SeLoadDriverPrivilege",           10u },
        { L"SeSystemProfilePrivilege",        11u },
        { L"SeSystemtimePrivilege",           12u },
        { L"SeProfileSingleProcessPrivilege", 13u },
        { L"SeIncreaseBasePriorityPrivilege", 14u },
        { L"SeCreatePagefilePrivilege",       15u },
        { L"SeCreatePermanentPrivilege",      16u },
        { L"SeBackupPrivilege",               17u },
        { L"SeRestorePrivilege",              18u },
        { L"SeShutdownPrivilege",             19u },
        { L"SeDebugPrivilege",                20u },
        { L"SeAuditPrivilege",                21u },
        { L"SeSystemEnvironmentPrivilege",    22u },
        { L"SeChangeNotifyPrivilege",         23u },
        { L"SeRemoteShutdownPrivilege",       24u },
        { L"SeUndockPrivilege",               25u },
        { L"SeManageVolumePrivilege",         28u },
        { L"SeImpersonatePrivilege",          29u },
        { L"SeCreateGlobalPrivilege",         30u },
        { L"SeCreateSymbolicLinkPrivilege",   35u },
    };
    for (size_t i = 0u; i < sizeof(kMap) / sizeof(kMap[0]); ++i) {
        if (AdvWstrEqIgnoreCase(lpName, kMap[i].name)) {
            lpLuid->lowPart  = kMap[i].lowPart;
            lpLuid->highPart = 0;
            AdvSetLastError(WIN_ERROR_SUCCESS);
            return 1;
        }
    }
    AdvSetLastError(1313u); // ERROR_NO_SUCH_PRIVILEGE
    return 0;
}

// Canonical 20-byte Win32 SECURITY_DESCRIPTOR_RELATIVE header
struct AdvSecurityDescriptorRelative {
    uint8_t  Revision;
    uint8_t  Sbz1;
    uint16_t Control;
    uint32_t Owner;
    uint32_t Group;
    uint32_t Sacl;
    uint32_t Dacl;
};
static_assert(sizeof(AdvSecurityDescriptorRelative) == 20);

__declspec(dllexport) int32_t GetFileSecurityW(
    const wchar_t* lpFileName,
    uint32_t /*RequestedInformation*/,
    void* pSecurityDescriptor,
    uint32_t nLength,
    uint32_t* lpnLengthNeeded
) noexcept {
    if (!lpFileName || !lpnLengthNeeded) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    constexpr uint32_t kNeed = static_cast<uint32_t>(sizeof(AdvSecurityDescriptorRelative));
    *lpnLengthNeeded = kNeed;
    if (!pSecurityDescriptor || nLength < kNeed) {
        AdvSetLastError(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    auto* sd = static_cast<AdvSecurityDescriptorRelative*>(pSecurityDescriptor);
    sd->Revision = 1u;
    sd->Sbz1     = 0u;
    sd->Control  = 0x8004u; // SE_SELF_RELATIVE | SE_DACL_PRESENT (NULL DACL -> full access)
    sd->Owner    = 0u;
    sd->Group    = 0u;
    sd->Sacl     = 0u;
    sd->Dacl     = 0u;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t SetFileSecurityW(
    const wchar_t* lpFileName,
    uint32_t /*SecurityInformation*/,
    void* pSecurityDescriptor
) noexcept {
    if (!lpFileName || !pSecurityDescriptor) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

// ============================================================================
// Milestone 148: CPython 3.14 / Retail Win64 Registry & Security Exports (10)
// ============================================================================

__declspec(dllexport) int32_t LookupPrivilegeValueA(
    const char* lpSystemName,
    const char* lpName,
    micant::abi::MicaLuid* lpLuid
) noexcept {
    if (!lpName || !lpLuid) { AdvSetLastError(WIN_ERROR_INVALID_PARAM); return 0; }
    wchar_t wSys[64]{};
    wchar_t wName[96]{};
    size_t i = 0u;
    if (lpSystemName) {
        while (lpSystemName[i] && i + 1u < 64u) { wSys[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpSystemName[i])); ++i; }
        wSys[i] = L'\0';
    }
    i = 0u;
    while (lpName[i] && i + 1u < 96u) { wName[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpName[i])); ++i; }
    wName[i] = L'\0';
    return LookupPrivilegeValueW(lpSystemName ? wSys : nullptr, wName, lpLuid);
}

__declspec(dllexport) uint32_t LsaNtStatusToWinError(uint32_t Status) noexcept {
    return AdvNtStatusToWin32(static_cast<uint64_t>(Status));
}

__declspec(dllexport) int32_t ConvertStringSecurityDescriptorToSecurityDescriptorW(
    const wchar_t* StringSecurityDescriptor,
    uint32_t StringSDRevision,
    void** SecurityDescriptor,
    uint32_t* SecurityDescriptorSize
) noexcept {
    if (!StringSecurityDescriptor || StringSDRevision != 1u || !SecurityDescriptor) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    constexpr uint32_t kSz = static_cast<uint32_t>(sizeof(AdvSecurityDescriptorRelative));
    auto* sd = static_cast<AdvSecurityDescriptorRelative*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 8u /*HEAP_ZERO_MEMORY*/, kSz));
    if (!sd) {
        AdvSetLastError(8u); // ERROR_NOT_ENOUGH_MEMORY
        return 0;
    }
    sd->Revision = 1u;
    sd->Sbz1     = 0u;
    sd->Control  = 0x8004u; // SE_SELF_RELATIVE | SE_DACL_PRESENT
    *SecurityDescriptor = sd;
    if (SecurityDescriptorSize) *SecurityDescriptorSize = kSz;
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

__declspec(dllexport) int32_t RegCreateKeyW(void* hKey, const wchar_t* lpSubKey, void** phkResult) noexcept {
    return RegCreateKeyExW(hKey, lpSubKey, 0u, nullptr, 0u, micant::abi::MICA_KEY_ALL_ACCESS, nullptr, phkResult, nullptr);
}

__declspec(dllexport) int32_t RegDeleteKeyExW(
    void* hKey,
    const wchar_t* lpSubKey,
    uint32_t /*samDesired*/,
    uint32_t Reserved
) noexcept {
    if (Reserved != 0u) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    return RegDeleteKeyW(hKey, lpSubKey);
}

__declspec(dllexport) int32_t RegEnumKeyExW(
    void* hKey,
    uint32_t dwIndex,
    wchar_t* lpName,
    uint32_t* lpcchName,
    uint32_t* /*lpReserved*/,
    wchar_t* lpClass,
    uint32_t* lpcchClass,
    void* lpftLastWriteTime
) noexcept {
    if (!lpName || !lpcchName) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    char nameA[128]{};
    uint64_t st = NtEnumerateKey(hKey, dwIndex, nameA, sizeof(nameA));
    if (!NtOk(st)) return static_cast<int32_t>(WIN_ERROR_NO_MORE_ITEMS);
    uint32_t cap = *lpcchName;
    uint32_t nlen = 0u;
    while (nameA[nlen] && nlen + 1u < cap) {
        lpName[nlen] = static_cast<wchar_t>(static_cast<uint8_t>(nameA[nlen]));
        ++nlen;
    }
    if (cap > 0u) lpName[nlen] = L'\0';
    *lpcchName = nlen;
    if (lpClass && lpcchClass && *lpcchClass > 0u) { lpClass[0] = L'\0'; *lpcchClass = 0u; }
    if (lpftLastWriteTime) {
        auto* ft = static_cast<uint64_t*>(lpftLastWriteTime);
        *ft = 0ULL;
    }
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegQueryInfoKeyW(
    void* hKey,
    wchar_t* lpClass,
    uint32_t* lpcchClass,
    uint32_t* /*lpReserved*/,
    uint32_t* lpcSubKeys,
    uint32_t* lpcbMaxSubKeyLen,
    uint32_t* lpcbMaxClassLen,
    uint32_t* lpcValues,
    uint32_t* lpcbMaxValueNameLen,
    uint32_t* lpcbMaxValueLen,
    uint32_t* lpcbSecurityDescriptor,
    void* lpftLastWriteTime
) noexcept {
    micant::abi::MicaCmQueryKeyReq info{};
    int32_t rc = RegQueryInfoKeyMica(hKey, &info);
    if (rc != 0) return rc;
    if (lpClass && lpcchClass && *lpcchClass > 0u) { lpClass[0] = L'\0'; *lpcchClass = 0u; }
    if (lpcSubKeys)             *lpcSubKeys = info.outSubKeyCount;
    if (lpcbMaxSubKeyLen)       *lpcbMaxSubKeyLen = 64u;
    if (lpcbMaxClassLen)        *lpcbMaxClassLen = 0u;
    if (lpcValues)              *lpcValues = info.outValueCount;
    if (lpcbMaxValueNameLen)    *lpcbMaxValueNameLen = 64u;
    if (lpcbMaxValueLen)        *lpcbMaxValueLen = 256u;
    if (lpcbSecurityDescriptor) *lpcbSecurityDescriptor = 20u;
    if (lpftLastWriteTime)      *static_cast<uint64_t*>(lpftLastWriteTime) = 0ULL;
    return static_cast<int32_t>(WIN_ERROR_SUCCESS);
}

__declspec(dllexport) int32_t RegConnectRegistryW(
    const wchar_t* lpMachineName,
    void* hKey,
    void** phkResult
) noexcept {
    if (!phkResult) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    if (lpMachineName && lpMachineName[0] != L'\0') {
        return 53; // ERROR_BAD_NETPATH
    }
    uintptr_t hv = reinterpret_cast<uintptr_t>(hKey);
    if (hv >= 0x80000000ULL && hv <= 0x80000007ULL) {
        *phkResult = hKey;
        return static_cast<int32_t>(WIN_ERROR_SUCCESS);
    }
    return RegOpenKeyExW(hKey, L"", 0u, 0x20019u /*KEY_READ*/, phkResult);
}

__declspec(dllexport) int32_t RegSaveKeyW(
    void* hKey,
    const wchar_t* lpFile,
    void* /*lpSecurityAttributes*/
) noexcept {
    if (!hKey || !lpFile || !lpFile[0]) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    return RegFlushKey(hKey);
}

__declspec(dllexport) int32_t RegLoadKeyW(
    void* hKey,
    const wchar_t* lpSubKey,
    const wchar_t* lpFile
) noexcept {
    if (!hKey || !lpSubKey || !lpFile) return static_cast<int32_t>(WIN_ERROR_INVALID_PARAM);
    return 1314; // ERROR_PRIVILEGE_NOT_HELD
}

// ============================================================================
// Milestone 150: Retail GNU Make Security Descriptor Initialization
// ============================================================================

__declspec(dllexport) int32_t InitializeSecurityDescriptor(
    void* pSecurityDescriptor,
    uint32_t dwRevision
) noexcept {
    if (!pSecurityDescriptor || dwRevision != 1u) {
        AdvSetLastError(WIN_ERROR_INVALID_PARAM);
        return 0;
    }
    auto* raw = static_cast<uint8_t*>(pSecurityDescriptor);
    for (size_t i = 0u; i < 40u; ++i) raw[i] = 0u; // sizeof(SECURITY_DESCRIPTOR) on x64 = 40
    raw[0] = 1u; // SECURITY_DESCRIPTOR_REVISION
    AdvSetLastError(WIN_ERROR_SUCCESS);
    return 1;
}

} // extern "C"
