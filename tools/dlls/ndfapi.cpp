// ============================================================================
// MicaNT: Sovereign System32\ndfapi.dll (138th Known DLL — Milestone 106)
// Zero direct syscalls! Routes Network Diagnostics Framework incident handles
// (MICA_NDF_HANDLE_TAG = 0xFF060000ULL) through ntdll!NtScMqQosNdfOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtScMqQosNdfOpMica(micant::abi::MicaScMqQosNdfOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr int32_t HR_S_OK       = 0;
constexpr int32_t HR_E_INVALID  = static_cast<int32_t>(0x80070057u);
constexpr int32_t HR_E_OUTOFMEM = static_cast<int32_t>(0x8007000Eu);
constexpr int32_t HR_E_HANDLE   = static_cast<int32_t>(0x80070006u);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline int32_t createNdfHandle(uint32_t kind, const uint16_t* lbl, void** outHandle) noexcept {
    if (!outHandle) return HR_E_INVALID;
    *outHandle = nullptr;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M106_MAGIC;
    req.op    = micant::abi::MICA_M106_OP_NDF_OPEN;
    req.arg0  = kind;
    size_t k = 0;
    if (lbl) {
        while (lbl[k] != 0u && k + 1u < sizeof(req.text)) {
            req.text[k] = (lbl[k] < 128u) ? static_cast<char>(lbl[k]) : '?';
            ++k;
        }
    }
    req.text[k] = '\0';
    if (NtScMqQosNdfOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return HR_E_OUTOFMEM;
    *outHandle = reinterpret_cast<void*>(req.handle);
    return HR_S_OK;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t NdfCreateConnectivityIncident(void** handle) noexcept {
    return createNdfHandle(1u, nullptr, handle);
}

__declspec(dllexport) int32_t NdfCreateDNSIncident(const uint16_t* hostname, uint16_t /*qtype*/, void** handle) noexcept {
    return createNdfHandle(2u, hostname, handle);
}

__declspec(dllexport) int32_t NdfCreateWebIncident(const uint16_t* url, void** handle) noexcept {
    return createNdfHandle(3u, url, handle);
}

__declspec(dllexport) int32_t NdfCreateWebIncidentEx(const uint16_t* url, int32_t /*useWinHttp*/, uint16_t* /*mod*/, void** handle) noexcept {
    return createNdfHandle(4u, url, handle);
}

__declspec(dllexport) int32_t NdfCreateSharingIncident(const uint16_t* sharename, void** handle) noexcept {
    return createNdfHandle(5u, sharename, handle);
}

__declspec(dllexport) int32_t NdfCreateWinSockIncident(
    uint64_t /*sock*/, const uint16_t* host, uint16_t /*port*/, const uint16_t* /*appId*/, void* /*sid*/, void** handle
) noexcept {
    return createNdfHandle(6u, host, handle);
}

__declspec(dllexport) int32_t NdfExecuteDiagnosis(void* handle, void* /*hwnd*/) noexcept {
    if (!handle) return HR_E_HANDLE;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M106_MAGIC;
    req.op     = micant::abi::MICA_M106_OP_NDF_DIAG;
    req.handle = reinterpret_cast<uint64_t>(handle);
    return (NtScMqQosNdfOpMica(&req, sizeof(req)) == 0ULL) ? HR_S_OK : HR_E_HANDLE;
}

__declspec(dllexport) int32_t NdfCloseIncident(void* handle) noexcept {
    if (!handle) return HR_E_HANDLE;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M106_MAGIC;
    req.op     = micant::abi::MICA_M106_OP_NDF_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(handle);
    return (NtScMqQosNdfOpMica(&req, sizeof(req)) == 0ULL) ? HR_S_OK : HR_E_HANDLE;
}

} // extern "C"
