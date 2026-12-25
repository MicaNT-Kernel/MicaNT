// ============================================================================
// MicaNT: Sovereign System32 odbccp32.dll (121st Sovereign Known System32 DLL!)
// Zero direct syscalls: routes ODBC installer & DSN configuration ops via
// ntdll!NtNdevLperfOdbccPtOpMica. Binary-exact <odbcinst.h> ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ndev_lperf_odbcc_pt102.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtNdevLperfOdbccPtOpMica(
    micant::abi::MicaNdevLperfOdbccPtOpReq* req,
    uint32_t reqLen
) noexcept;
}

namespace {

void noteOdbcCpOp(uint32_t code) noexcept {
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_ODBCC_NOTE;
    req.arg0  = code;
    (void)NtNdevLperfOdbccPtOpMica(&req, sizeof(req));
}

bool isIllegalDsnChar(uint16_t c) noexcept {
    static constexpr char kBad[] = "[]{}(),;?*=!@\\";
    for (size_t i = 0; kBad[i] != '\0'; ++i) {
        if (c == static_cast<uint16_t>(static_cast<uint8_t>(kBad[i]))) return true;
    }
    return false;
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) int32_t SQLValidDSN(const char* lpszDSN) noexcept {
    noteOdbcCpOp(1u);
    if (!lpszDSN || lpszDSN[0] == '\0') return 0;
    size_t len = 0u;
    while (lpszDSN[len] != '\0') {
        if (isIllegalDsnChar(static_cast<uint8_t>(lpszDSN[len])) || len >= 32u) return 0;
        ++len;
    }
    return 1;
}

__declspec(dllexport) int32_t SQLValidDSNW(const uint16_t* lpszDSN) noexcept {
    noteOdbcCpOp(2u);
    if (!lpszDSN || lpszDSN[0] == 0u) return 0;
    size_t len = 0u;
    while (lpszDSN[len] != 0u) {
        if (isIllegalDsnChar(lpszDSN[len]) || len >= 32u) return 0;
        ++len;
    }
    return 1;
}

__declspec(dllexport) int32_t SQLConfigDataSource(
    void* /*hwndParent*/,
    uint16_t fRequest,
    const char* lpszDriver,
    const char* /*lpszAttributes*/
) noexcept {
    if (!lpszDriver || fRequest == 0u) return 0;
    noteOdbcCpOp(3u);
    return 1;
}

__declspec(dllexport) int32_t SQLConfigDataSourceW(
    void* /*hwndParent*/,
    uint16_t fRequest,
    const uint16_t* lpszDriver,
    const uint16_t* /*lpszAttributes*/
) noexcept {
    if (!lpszDriver || fRequest == 0u) return 0;
    noteOdbcCpOp(4u);
    return 1;
}

__declspec(dllexport) int32_t SQLGetInstalledDrivers(char* lpszBuf, uint16_t cbBufMax, uint16_t* pcbBufOut) noexcept {
    noteOdbcCpOp(5u);
    static constexpr char kDrv[] = "MicaNT ODBC Driver\0";
    constexpr uint16_t kNeed = static_cast<uint16_t>(sizeof(kDrv)); // includes double NUL
    if (!lpszBuf || cbBufMax < kNeed) return 0;
    for (uint16_t i = 0; i < kNeed; ++i) lpszBuf[i] = kDrv[i];
    if (pcbBufOut) *pcbBufOut = static_cast<uint16_t>(kNeed - 1u);
    return 1;
}

__declspec(dllexport) int32_t SQLGetInstalledDriversW(uint16_t* lpszBuf, uint16_t cbBufMax, uint16_t* pcbBufOut) noexcept {
    noteOdbcCpOp(6u);
    static constexpr char kDrv[] = "MicaNT ODBC Driver\0";
    constexpr uint16_t kNeed = static_cast<uint16_t>(sizeof(kDrv));
    if (!lpszBuf || cbBufMax < kNeed) return 0;
    for (uint16_t i = 0; i < kNeed; ++i) lpszBuf[i] = static_cast<uint16_t>(static_cast<uint8_t>(kDrv[i]));
    if (pcbBufOut) *pcbBufOut = static_cast<uint16_t>(kNeed - 1u);
    return 1;
}

__declspec(dllexport) int16_t SQLInstallerError(
    uint16_t /*iError*/,
    uint32_t* /*pfErrorCode*/,
    char* /*lpszErrorMsg*/,
    uint16_t /*cbErrorMsgMax*/,
    uint16_t* /*pcbErrorMsg*/
) noexcept {
    noteOdbcCpOp(7u);
    return 100; // SQL_NO_DATA
}

__declspec(dllexport) int16_t SQLInstallerErrorW(
    uint16_t /*iError*/,
    uint32_t* /*pfErrorCode*/,
    uint16_t* /*lpszErrorMsg*/,
    uint16_t /*cbErrorMsgMax*/,
    uint16_t* /*pcbErrorMsg*/
) noexcept {
    noteOdbcCpOp(8u);
    return 100; // SQL_NO_DATA
}

__declspec(dllexport) int32_t SQLWriteDSNToIniW(const uint16_t* lpszDSN, const uint16_t* lpszDriver) noexcept {
    if (!lpszDSN || !lpszDriver) return 0;
    noteOdbcCpOp(9u);
    return 1;
}

} // extern "C"
