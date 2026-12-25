// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\computenetwork.dll (202nd Known DLL!)
// Windows 10/11 Host Compute Networking (HCN) Virtual Network/Endpoint API
// Disjoint Extended 16-Bit Handle Tag: 0xFF360000ULL (MICA_HCN_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtD3dc37Dx942HcsHcnOpMica(micant::abi::MicaD3dc37Dx942HcsHcnOpReq* req, uint32_t reqLen) noexcept;

namespace {

static uint64_t openHcnHandle(uint64_t kindVal) noexcept {
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
    req.magic = micant::abi::MICA_M122_MAGIC;
    req.op    = micant::abi::MICA_M122_OP_HCN_OPEN;
    req.val64 = kindVal;
    uint64_t st = NtD3dc37Dx942HcsHcnOpMica(&req, sizeof(req));
    return (st == 0ULL) ? req.handle : 0ULL;
}

static bool closeHcnHandle(void* h) noexcept {
    if (!h) return false;
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
    req.magic  = micant::abi::MICA_M122_MAGIC;
    req.op     = micant::abi::MICA_M122_OP_HCN_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(h);
    return NtD3dc37Dx942HcsHcnOpMica(&req, sizeof(req)) == 0ULL;
}

static void noteHcn(uint32_t arg0) noexcept {
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
    req.magic = micant::abi::MICA_M122_MAGIC;
    req.op    = micant::abi::MICA_M122_OP_HCN_NOTE;
    req.arg0  = arg0;
    (void)NtD3dc37Dx942HcsHcnOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t HcnCreateNetwork(
    const void* id, const uint16_t* settings, void** network, uint16_t** errorRecord
) noexcept {
    if (errorRecord) *errorRecord = nullptr;
    if (!id || !settings || !network) return static_cast<int32_t>(0x80070057u);
    uint64_t h = openHcnHandle(1u);
    if (!h) return static_cast<int32_t>(0x8007000Eu);
    *network = reinterpret_cast<void*>(h);
    return 0;
}

__declspec(dllexport) int32_t HcnOpenNetwork(
    const void* id, void** network, uint16_t** errorRecord
) noexcept {
    if (errorRecord) *errorRecord = nullptr;
    if (!id || !network) return static_cast<int32_t>(0x80070057u);
    uint64_t h = openHcnHandle(2u);
    if (!h) return static_cast<int32_t>(0x8007000Eu);
    *network = reinterpret_cast<void*>(h);
    return 0;
}

__declspec(dllexport) int32_t HcnCloseNetwork(void* network) noexcept {
    return closeHcnHandle(network) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t HcnDeleteNetwork(const void* id, uint16_t** errorRecord) noexcept {
    if (errorRecord) *errorRecord = nullptr;
    if (!id) return static_cast<int32_t>(0x80070057u);
    noteHcn(3u);
    return 0;
}

__declspec(dllexport) int32_t HcnCreateEndpoint(
    void* network, const void* id, const uint16_t* settings, void** endpoint, uint16_t** errorRecord
) noexcept {
    if (errorRecord) *errorRecord = nullptr;
    if (!network || !id || !settings || !endpoint) return static_cast<int32_t>(0x80070057u);
    uint64_t h = openHcnHandle(4u);
    if (!h) return static_cast<int32_t>(0x8007000Eu);
    *endpoint = reinterpret_cast<void*>(h);
    return 0;
}

__declspec(dllexport) int32_t HcnCloseEndpoint(void* endpoint) noexcept {
    return closeHcnHandle(endpoint) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t HcnQueryNetworkProperties(
    void* network, const uint16_t* /*query*/, uint16_t** properties, uint16_t** errorRecord
) noexcept {
    if (properties) *properties = nullptr;
    if (errorRecord) *errorRecord = nullptr;
    if (!network) return static_cast<int32_t>(0x80070057u);
    noteHcn(5u);
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
