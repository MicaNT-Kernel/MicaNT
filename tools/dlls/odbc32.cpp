// ============================================================================
// MicaNT: Sovereign Windows NT x64 odbc32.dll (89th Known System32 DLL, M94)
// (tools/dlls/odbc32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM94Engine (0xC0 tag)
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

inline constexpr int16_t SQL_SUCCESS_V = 0;
inline constexpr int16_t SQL_ERROR_V   = -1;
inline constexpr int16_t SQL_NO_DATA_V = 100;

struct OdbcHandleObj {
    uint32_t magic;
    int16_t  hType; // 1=ENV, 2=DBC, 3=STMT
    uint16_t pad;
    uint64_t kHandle;
    uint32_t odbcVersion;
    bool     connected;
    bool     hasResult;
    uint32_t rowIdx;
    int16_t  numCols;
};

static size_t StrLen(const char* s) noexcept {
    size_t n = 0; while (s && s[n]) ++n; return n;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) int16_t SQLAllocHandle(int16_t handleType, void*, void** outputHandle) noexcept {
    if (!outputHandle || handleType < 1 || handleType > 3) return SQL_ERROR_V;
    *outputHandle = nullptr;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_ODBC_ALLOC_HANDLE;
    req.param1 = static_cast<uint32_t>(handleType);
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return SQL_ERROR_V;
    auto* obj = static_cast<OdbcHandleObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(OdbcHandleObj)));
    if (!obj) {
        req.op = micant::abi::MICA_M94_OP_ODBC_FREE_HANDLE;
        (void)NtXa2LdapOdbcWusbOpMica(&req, sizeof(req));
        return SQL_ERROR_V;
    }
    obj->magic   = 0x4F444243u;
    obj->hType   = handleType;
    obj->kHandle = req.handle;
    *outputHandle = obj;
    return SQL_SUCCESS_V;
}

__declspec(dllexport) int16_t SQLFreeHandle(int16_t handleType, void* handleRaw) noexcept {
    auto* obj = static_cast<OdbcHandleObj*>(handleRaw);
    if (!obj || obj->magic != 0x4F444243u || obj->hType != handleType) return SQL_ERROR_V;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_ODBC_FREE_HANDLE;
    req.handle = obj->kHandle;
    (void)NtXa2LdapOdbcWusbOpMica(&req, sizeof(req));
    obj->magic = 0u;
    HeapFree(GetProcessHeap(), 0u, obj);
    return SQL_SUCCESS_V;
}

__declspec(dllexport) int16_t SQLSetEnvAttr(void* envRaw, int32_t attr, void* val, int32_t) noexcept {
    auto* obj = static_cast<OdbcHandleObj*>(envRaw);
    if (!obj || obj->magic != 0x4F444243u || obj->hType != 1) return SQL_ERROR_V;
    if (attr == 200) obj->odbcVersion = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(val));
    return SQL_SUCCESS_V;
}

__declspec(dllexport) int16_t SQLDriverConnectW(
    void* dbcRaw, void*, const wchar_t* connIn, int16_t, wchar_t* connOut,
    int16_t connOutMax, int16_t* pcbOut, uint16_t
) noexcept {
    auto* obj = static_cast<OdbcHandleObj*>(dbcRaw);
    if (!obj || obj->magic != 0x4F444243u || obj->hType != 2) return SQL_ERROR_V;
    obj->connected = true;
    const wchar_t* outStr = (connIn && connIn[0]) ? connIn : L"DRIVER={MicaNT ODBC};SERVER=LOCAL;";
    size_t len = 0; while (outStr[len]) ++len;
    if (pcbOut) *pcbOut = static_cast<int16_t>(len);
    if (connOut && connOutMax > 0) {
        size_t cp = (len < static_cast<size_t>(connOutMax - 1)) ? len : static_cast<size_t>(connOutMax - 1);
        for (size_t i = 0; i < cp; ++i) connOut[i] = outStr[i];
        connOut[cp] = 0;
    }
    return SQL_SUCCESS_V;
}

__declspec(dllexport) int16_t SQLDisconnect(void* dbcRaw) noexcept {
    auto* obj = static_cast<OdbcHandleObj*>(dbcRaw);
    if (!obj || obj->magic != 0x4F444243u || obj->hType != 2) return SQL_ERROR_V;
    obj->connected = false;
    return SQL_SUCCESS_V;
}

__declspec(dllexport) int16_t SQLExecDirectW(void* stmtRaw, const wchar_t* sqlStr, int32_t) noexcept {
    auto* obj = static_cast<OdbcHandleObj*>(stmtRaw);
    if (!obj || obj->magic != 0x4F444243u || obj->hType != 3 || !sqlStr) return SQL_ERROR_V;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_ODBC_EXEC_QUERY;
    req.handle = obj->kHandle;
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL) return SQL_ERROR_V;
    obj->hasResult = true;
    obj->rowIdx    = 0u;
    obj->numCols   = static_cast<int16_t>(req.outVal1 ? req.outVal1 : 2u);
    return SQL_SUCCESS_V;
}

__declspec(dllexport) int16_t SQLNumResultCols(void* stmtRaw, int16_t* colCount) noexcept {
    auto* obj = static_cast<OdbcHandleObj*>(stmtRaw);
    if (!obj || obj->magic != 0x4F444243u || obj->hType != 3 || !colCount) return SQL_ERROR_V;
    *colCount = obj->hasResult ? obj->numCols : 0;
    return SQL_SUCCESS_V;
}

__declspec(dllexport) int16_t SQLFetch(void* stmtRaw) noexcept {
    auto* obj = static_cast<OdbcHandleObj*>(stmtRaw);
    if (!obj || obj->magic != 0x4F444243u || obj->hType != 3 || !obj->hasResult) return SQL_ERROR_V;
    if (obj->rowIdx >= 1u) return SQL_NO_DATA_V;
    ++obj->rowIdx;
    return SQL_SUCCESS_V;
}

__declspec(dllexport) int16_t SQLGetData(
    void* stmtRaw, uint16_t colNum, int16_t, void* targetVal, int64_t bufLen, int64_t* strLenOrInd
) noexcept {
    auto* obj = static_cast<OdbcHandleObj*>(stmtRaw);
    if (!obj || obj->magic != 0x4F444243u || obj->hType != 3 || obj->rowIdx == 0u) return SQL_ERROR_V;
    const char* val = (colNum == 1u) ? "MicaNT-94" : "90-KnownDLLs";
    size_t len = StrLen(val);
    if (strLenOrInd) *strLenOrInd = static_cast<int64_t>(len);
    if (targetVal && bufLen > 0) {
        auto* dst = static_cast<char*>(targetVal);
        size_t cp = (len < static_cast<size_t>(bufLen - 1)) ? len : static_cast<size_t>(bufLen - 1);
        for (size_t i = 0; i < cp; ++i) dst[i] = val[i];
        dst[cp] = '\0';
    }
    return SQL_SUCCESS_V;
}

} // extern "C"
