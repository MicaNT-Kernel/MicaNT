// ============================================================================
// MicaNT: Sovereign System32\mqrt.dll (136th Known DLL — Milestone 106)
// Zero direct syscalls! Routes MSMQ queue & cursor handles (0xFF040000ULL)
// through ntdll.dll!NtScMqQosNdfOpMica (SSN 0x144).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtScMqQosNdfOpMica(micant::abi::MicaScMqQosNdfOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr int32_t MQ_OK               = 0;
constexpr int32_t MQ_ERROR_INVALID_P  = static_cast<int32_t>(0xC00E0006u);
constexpr int32_t MQ_ERROR_INVALID_H  = static_cast<int32_t>(0xC00E0007u);
constexpr int32_t MQ_ERROR_INSUFF_MEM = static_cast<int32_t>(0xC00E0027u);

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

inline void noteMq() noexcept {
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M106_MAGIC;
    req.op    = micant::abi::MICA_M106_OP_MQ_NOTE;
    (void)NtScMqQosNdfOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t MQCreateQueue(
    void* /*sd*/, void* /*props*/, uint16_t* lpwcsFormatName, uint32_t* lpdwFormatNameLength
) noexcept {
    noteMq();
    if (!lpwcsFormatName || !lpdwFormatNameLength) return MQ_ERROR_INVALID_P;
    static constexpr char kFmt[] = "DIRECT=OS:micant\\private$\\m106q";
    uint32_t len = 0u;
    while (kFmt[len]) ++len;
    if (*lpdwFormatNameLength < len + 1u) { *lpdwFormatNameLength = len + 1u; return static_cast<int32_t>(0xC00E001Fu); }
    for (uint32_t i = 0; i < len; ++i) lpwcsFormatName[i] = static_cast<uint8_t>(kFmt[i]);
    lpwcsFormatName[len] = 0u;
    *lpdwFormatNameLength = len + 1u;
    return MQ_OK;
}

__declspec(dllexport) int32_t MQDeleteQueue(const uint16_t* lpwcsFormatName) noexcept {
    noteMq();
    return lpwcsFormatName ? MQ_OK : MQ_ERROR_INVALID_P;
}

__declspec(dllexport) int32_t MQOpenQueue(
    const uint16_t* lpwcsFormatName, uint32_t dwAccess, uint32_t dwShareMode, void** phQueue
) noexcept {
    if (!lpwcsFormatName || !phQueue) return MQ_ERROR_INVALID_P;
    *phQueue = nullptr;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M106_MAGIC;
    req.op    = micant::abi::MICA_M106_OP_MQ_OPEN;
    req.arg0  = dwAccess;
    req.flags = dwShareMode;
    wideToAscii(lpwcsFormatName, req.text, sizeof(req.text));
    if (NtScMqQosNdfOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return MQ_ERROR_INSUFF_MEM;
    *phQueue = reinterpret_cast<void*>(req.handle);
    return MQ_OK;
}

__declspec(dllexport) int32_t MQCloseQueue(void* hQueue) noexcept {
    if (!hQueue) return MQ_ERROR_INVALID_H;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M106_MAGIC;
    req.op     = micant::abi::MICA_M106_OP_MQ_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hQueue);
    return (NtScMqQosNdfOpMica(&req, sizeof(req)) == 0ULL) ? MQ_OK : MQ_ERROR_INVALID_H;
}

__declspec(dllexport) int32_t MQSendMessage(void* hQueue, void* /*props*/, void* /*tx*/) noexcept {
    if (!hQueue) return MQ_ERROR_INVALID_H;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M106_MAGIC;
    req.op     = micant::abi::MICA_M106_OP_MQ_SEND;
    req.handle = reinterpret_cast<uint64_t>(hQueue);
    return (NtScMqQosNdfOpMica(&req, sizeof(req)) == 0ULL) ? MQ_OK : MQ_ERROR_INVALID_H;
}

__declspec(dllexport) int32_t MQReceiveMessage(
    void* hQueue, uint32_t /*timeout*/, uint32_t /*action*/, void* /*props*/,
    void* /*ov*/, void* /*cb*/, void* /*cursor*/, void* /*tx*/
) noexcept {
    if (!hQueue) return MQ_ERROR_INVALID_H;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M106_MAGIC;
    req.op     = micant::abi::MICA_M106_OP_MQ_RECV;
    req.handle = reinterpret_cast<uint64_t>(hQueue);
    return (NtScMqQosNdfOpMica(&req, sizeof(req)) == 0ULL) ? MQ_OK : MQ_ERROR_INVALID_H;
}

__declspec(dllexport) int32_t MQCreateCursor(void* hQueue, void** phCursor) noexcept {
    if (!hQueue || !phCursor) return MQ_ERROR_INVALID_P;
    *phCursor = nullptr;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M106_MAGIC;
    req.op    = micant::abi::MICA_M106_OP_MQ_OPEN;
    req.arg0  = 0x100u; // cursor kind
    req.text[0] = 'c'; req.text[1] = 'u'; req.text[2] = 'r'; req.text[3] = '\0';
    if (NtScMqQosNdfOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return MQ_ERROR_INSUFF_MEM;
    *phCursor = reinterpret_cast<void*>(req.handle);
    return MQ_OK;
}

__declspec(dllexport) int32_t MQCloseCursor(void* hCursor) noexcept {
    return MQCloseQueue(hCursor);
}

__declspec(dllexport) int32_t MQPathNameToFormatName(
    const uint16_t* lpwcsPathName, uint16_t* lpwcsFormatName, uint32_t* lpdwFormatNameLength
) noexcept {
    noteMq();
    if (!lpwcsPathName || !lpwcsFormatName || !lpdwFormatNameLength) return MQ_ERROR_INVALID_P;
    static constexpr char kPfx[] = "DIRECT=OS:";
    uint32_t plen = 0u; while (lpwcsPathName[plen] != 0u) ++plen;
    uint32_t total = 10u + plen + 1u;
    if (*lpdwFormatNameLength < total) { *lpdwFormatNameLength = total; return static_cast<int32_t>(0xC00E001Fu); }
    for (uint32_t i = 0; i < 10u; ++i) lpwcsFormatName[i] = static_cast<uint8_t>(kPfx[i]);
    for (uint32_t i = 0; i < plen; ++i) lpwcsFormatName[10u + i] = lpwcsPathName[i];
    lpwcsFormatName[10u + plen] = 0u;
    *lpdwFormatNameLength = total;
    return MQ_OK;
}

} // extern "C"
