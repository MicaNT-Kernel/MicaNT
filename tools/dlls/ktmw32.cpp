/**
 * @file ktmw32.cpp
 * @brief Sovereign Windows NT x64 Kernel Transaction Manager Win32 API DLL
 *        (C:\Windows\System32\ktmw32.dll, 43rd Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <ktmw32.h> transaction APIs (CreateTransaction, OpenTransaction, CommitTransaction,
 * RollbackTransaction, GetTransactionId, GetTransactionInformation, SetTransactionInformation,
 * TransactionManager/ResourceManager/Enlistment & Transactional Registry staging) directly into
 * Ring-0 BareMetalKtmWnfKsp82Engine (handle tag 0x78, SSN 0x114).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ktm_wnf_ksp82.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtKtmWnfKspOpMica(micant::abi::MicaKtmWnfKspOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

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

namespace {

static inline void* InvHandle() noexcept {
    return reinterpret_cast<void*>(static_cast<uintptr_t>(-1));
}

static uint32_t NtToWin32(uint32_t st) noexcept {
    if (st == 0u) return 0u;
    if (st == 0xC0190003u) return 6701u; // ERROR_TRANSACTION_NOT_ACTIVE
    if (st == 0xC0000008u) return 6u;    // ERROR_INVALID_HANDLE
    if (st == 0xC000000Du) return 87u;   // ERROR_INVALID_PARAMETER
    if (st == 0xC0000023u) return 122u;  // ERROR_INSUFFICIENT_BUFFER
    if (st == 0xC0000034u) return 2u;    // ERROR_FILE_NOT_FOUND
    if (st == 0xC000009Au) return 8u;    // ERROR_NOT_ENOUGH_MEMORY
    return 31u;
}

static void WideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            uint16_t c = static_cast<uint16_t>(src[i]);
            dst[i] = (c < 128u) ? static_cast<char>(c) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

static void AsciiToWide(const char* src, wchar_t* dst, size_t maxWchars) noexcept {
    if (!dst || maxWchars == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < maxWchars) {
            dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
            ++i;
        }
    }
    dst[i] = 0;
}

static uint32_t CallK82(micant::abi::MicaKtmWnfKspOpReq& req) noexcept {
    uint64_t nt = NtKtmWnfKspOpMica(&req, sizeof(req));
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    return req.status;
}

} // namespace

__declspec(dllexport) void* CreateTransaction(
    void*          /*lpTransactionAttributes*/,
    const void*    uow,
    uint32_t       /*createOptions*/,
    uint32_t       isolationLevel,
    uint32_t       isolationFlags,
    uint32_t       timeout,
    const wchar_t* description
) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_CREATE;
    req.param1 = isolationLevel;
    req.param2 = isolationFlags;
    req.param3 = timeout;
    if (uow) memcpy(req.guid, uow, 16u);
    if (description) WideToAscii(description, req.name, sizeof(req.name));
    uint32_t st = CallK82(req);
    if (st != 0u || req.handle == 0ULL) {
        SetLastError(NtToWin32(st));
        return InvHandle();
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* OpenTransaction(
    uint32_t    /*dwDesiredAccess*/,
    const void* transactionId
) noexcept {
    if (!transactionId) { SetLastError(87u); return InvHandle(); }
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op = micant::abi::MICA_K82_OP_TX_OPEN;
    memcpy(req.guid, transactionId, 16u);
    uint32_t st = CallK82(req);
    if (st != 0u || req.handle == 0ULL) {
        SetLastError(NtToWin32(st));
        return InvHandle();
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t CommitTransaction(void* hTx) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_COMMIT;
    req.handle = reinterpret_cast<uint64_t>(hTx);
    uint32_t st = CallK82(req);
    if (st != 0u) { SetLastError(NtToWin32(st)); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CommitTransactionAsync(void* hTx) noexcept {
    return CommitTransaction(hTx);
}

__declspec(dllexport) int32_t RollbackTransaction(void* hTx) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_ROLLBACK;
    req.handle = reinterpret_cast<uint64_t>(hTx);
    uint32_t st = CallK82(req);
    if (st != 0u) { SetLastError(NtToWin32(st)); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t RollbackTransactionAsync(void* hTx) noexcept {
    return RollbackTransaction(hTx);
}

__declspec(dllexport) int32_t GetTransactionId(void* hTx, void* outGuid) noexcept {
    if (!outGuid) { SetLastError(87u); return 0; }
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_QUERY;
    req.handle = reinterpret_cast<uint64_t>(hTx);
    uint32_t st = CallK82(req);
    if (st != 0u) { SetLastError(NtToWin32(st)); return 0; }
    memcpy(outGuid, req.guid, 16u);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t GetTransactionInformation(
    void*     hTx,
    uint32_t* outcome,
    uint32_t* isolationLevel,
    uint32_t* isolationFlags,
    uint32_t* timeout,
    uint32_t  bufferLength,
    wchar_t*  description
) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_QUERY;
    req.handle = reinterpret_cast<uint64_t>(hTx);
    uint32_t st = CallK82(req);
    if (st != 0u) { SetLastError(NtToWin32(st)); return 0; }
    if (outcome)        *outcome        = req.param1;
    if (isolationLevel) *isolationLevel = req.param2;
    if (isolationFlags) *isolationFlags = req.param3;
    if (timeout)        *timeout        = req.param4;
    if (description && bufferLength >= 2u) {
        AsciiToWide(req.name, description, bufferLength / 2u);
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetTransactionInformation(
    void*          hTx,
    uint32_t       isolationLevel,
    uint32_t       isolationFlags,
    uint32_t       timeout,
    const wchar_t* description
) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_SET_INFO;
    req.handle = reinterpret_cast<uint64_t>(hTx);
    req.param1 = isolationLevel;
    req.param2 = isolationFlags;
    req.param3 = timeout;
    if (description) WideToAscii(description, req.name, sizeof(req.name));
    uint32_t st = CallK82(req);
    if (st != 0u) { SetLastError(NtToWin32(st)); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* CreateTransactionManager(
    void* /*sa*/, const wchar_t* logName, uint32_t /*opts*/, uint32_t /*strength*/
) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_OBJ_CREATE;
    req.param1 = 1u; // TM
    if (logName) WideToAscii(logName, req.name, sizeof(req.name));
    uint32_t st = CallK82(req);
    if (st != 0u || req.handle == 0ULL) { SetLastError(NtToWin32(st)); return InvHandle(); }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t GetTransactionManagerId(void* hTm, void* outGuid) noexcept {
    return GetTransactionId(hTm, outGuid);
}

__declspec(dllexport) void* CreateResourceManager(
    void* /*sa*/, const void* rmGuid, uint32_t /*opts*/, void* /*hTm*/, const wchar_t* desc
) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_OBJ_CREATE;
    req.param1 = 2u; // RM
    if (rmGuid) memcpy(req.guid, rmGuid, 16u);
    if (desc) WideToAscii(desc, req.name, sizeof(req.name));
    uint32_t st = CallK82(req);
    if (st != 0u || req.handle == 0ULL) { SetLastError(NtToWin32(st)); return InvHandle(); }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* CreateEnlistment(
    void* /*sa*/, void* /*hRm*/, void* /*hTx*/, uint32_t /*mask*/, uint32_t /*opts*/, void* /*key*/
) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_TX_OBJ_CREATE;
    req.param1 = 3u; // Enlistment
    uint32_t st = CallK82(req);
    if (st != 0u || req.handle == 0ULL) { SetLastError(NtToWin32(st)); return InvHandle(); }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t GetEnlistmentId(void* hEnl, void* outGuid) noexcept {
    return GetTransactionId(hEnl, outGuid);
}

__declspec(dllexport) int32_t PrePrepareComplete(void*, void*) noexcept { SetLastError(0u); return 1; }
__declspec(dllexport) int32_t PrepareComplete(void*, void*) noexcept    { SetLastError(0u); return 1; }
__declspec(dllexport) int32_t CommitComplete(void*, void*) noexcept     { SetLastError(0u); return 1; }
__declspec(dllexport) int32_t RollbackComplete(void*, void*) noexcept   { SetLastError(0u); return 1; }
__declspec(dllexport) int32_t ReadOnlyEnlistment(void*, void*) noexcept { SetLastError(0u); return 1; }
__declspec(dllexport) int32_t SinglePhaseReject(void*, void*) noexcept  { SetLastError(0u); return 1; }

// MicaNT Ring-0 Transactional Registry Helper (atomic ACID stage -> CommitTransaction flushes to NTFS regf!)
__declspec(dllexport) int32_t RegSetValueTransactedMica(
    void*          hTx,
    const char*    subKeyAscii,
    const char*    valNameAscii,
    uint32_t       type,
    const void*    data,
    uint32_t       dataBytes
) noexcept {
    if (!subKeyAscii || !valNameAscii || dataBytes > 128u) { SetLastError(87u); return 0; }
    uint8_t utf16[128]{};
    const void* stagePtr = data;
    uint32_t stageLen    = dataBytes;
    if ((type == 1u /*REG_SZ*/ || type == 2u /*REG_EXPAND_SZ*/) && data) {
        const auto* src = static_cast<const uint8_t*>(data);
        uint32_t out = 0u;
        for (uint32_t j = 0u; j < dataBytes && out + 2u <= sizeof(utf16); ++j) {
            utf16[out++] = src[j];
            utf16[out++] = 0u;
            if (src[j] == 0u) break;
        }
        if (out == 0u || (out >= 2u && (utf16[out - 2u] != 0u || utf16[out - 1u] != 0u))) {
            if (out + 2u <= sizeof(utf16)) { utf16[out++] = 0u; utf16[out++] = 0u; }
        }
        stagePtr = utf16;
        stageLen = out;
    }
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op         = micant::abi::MICA_K82_OP_TX_STAGE_REG;
    req.handle     = reinterpret_cast<uint64_t>(hTx);
    req.param1     = type;
    req.inBufVa    = reinterpret_cast<uint64_t>(stagePtr);
    req.inBufBytes = stageLen;
    size_t i = 0u;
    while (subKeyAscii[i] && i + 1u < sizeof(req.subKey)) { req.subKey[i] = subKeyAscii[i]; ++i; }
    req.subKey[i] = '\0';
    i = 0u;
    while (valNameAscii[i] && i + 1u < sizeof(req.name)) { req.name[i] = valNameAscii[i]; ++i; }
    req.name[i] = '\0';

    uint32_t st = CallK82(req);
    if (st != 0u) { SetLastError(NtToWin32(st)); return 0; }
    SetLastError(0u);
    return 1;
}

} // extern "C"
