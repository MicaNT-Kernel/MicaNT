// ============================================================================
// MicaNT: Sovereign System32\txfw32.dll (129th Known DLL — Milestone 104)
// Zero direct syscalls! Routes all TxF log read contexts (0xFE) & record reads
// through ntdll.dll!NtHlinkIcmTxfGpOpMica (SSN 0x140).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hlink_icm_txf_gp104.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtHlinkIcmTxfGpOpMica(micant::abi::MicaHlinkIcmTxfGpOpReq* req, uint32_t len) noexcept;
}

namespace {

uint16_t g_miniVersion = 0xFFFFu; // TXF_MINIVERSION_DEFAULT_VIEW

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void wideToAscii(const uint16_t* src, char* dst, size_t cap) noexcept {
    size_t k = 0;
    if (src) {
        while (src[k] != 0u && k + 1u < cap) {
            dst[k] = (src[k] < 128u) ? static_cast<char>(src[k]) : '?';
            ++k;
        }
    }
    dst[k] = '\0';
}

struct TxfLogRecordBase {
    uint16_t version;
    uint16_t recordType;
    uint32_t recordLength;
};
static_assert(sizeof(TxfLogRecordBase) == 8u, "TXF_LOG_RECORD_BASE must be 8 bytes");

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t TxfLogCreateFileReadContext(
    const uint16_t* logPath, uint64_t begLsn, uint64_t endLsn, void* /*txfFileId*/, void** outCtx
) noexcept {
    (void)begLsn; (void)endLsn;
    if (!outCtx) return 0;
    *outCtx = nullptr;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_TXF_OPEN;
    req.arg0  = 1u;
    wideToAscii(logPath, req.text, sizeof(req.text));
    if (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0;
    *outCtx = reinterpret_cast<void*>(req.handle);
    return 1;
}

__declspec(dllexport) int32_t TxfLogCreateRangeReadContext(
    const uint16_t* logPath, uint64_t begLsn, uint64_t endLsn, uint64_t* /*txfFileId*/, void** outCtx
) noexcept {
    (void)begLsn; (void)endLsn;
    if (!outCtx) return 0;
    *outCtx = nullptr;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_TXF_OPEN;
    req.arg0  = 2u;
    wideToAscii(logPath, req.text, sizeof(req.text));
    if (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0;
    *outCtx = reinterpret_cast<void*>(req.handle);
    return 1;
}

__declspec(dllexport) int32_t TxfLogDestroyReadContext(void* txfLogContext) noexcept {
    if (!txfLogContext) return 0;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M104_MAGIC;
    req.op     = micant::abi::MICA_M104_OP_TXF_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(txfLogContext);
    return (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t TxfLogReadRecords(
    void* txfLogContext, uint32_t bufferLength, void* buffer, uint32_t* bytesUsed, uint32_t* recordCount
) noexcept {
    if (!txfLogContext || !buffer || bufferLength < sizeof(TxfLogRecordBase)) return 0;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M104_MAGIC;
    req.op     = micant::abi::MICA_M104_OP_TXF_READ;
    req.handle = reinterpret_cast<uint64_t>(txfLogContext);
    if (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) != 0ULL) return 0;

    auto* rec = static_cast<TxfLogRecordBase*>(buffer);
    rec->version      = 1u;
    rec->recordType   = 1u; // TXF_LOG_RECORD_TYPE_WRITE
    rec->recordLength = sizeof(TxfLogRecordBase);
    if (bytesUsed)   *bytesUsed   = sizeof(TxfLogRecordBase);
    if (recordCount) *recordCount = req.outCount;
    return 1;
}

__declspec(dllexport) int32_t TxfSetThreadMiniVersionForCreate(uint16_t miniVersion) noexcept {
    __atomic_store_n(&g_miniVersion, miniVersion, __ATOMIC_RELEASE);
    return 1;
}

__declspec(dllexport) void TxfGetThreadMiniVersionForCreate(uint16_t* miniVersion) noexcept {
    if (miniVersion) *miniVersion = __atomic_load_n(&g_miniVersion, __ATOMIC_ACQUIRE);
}

} // extern "C"
