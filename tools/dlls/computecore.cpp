// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\computecore.dll (201st Known DLL!)
// Windows 10/11 Host Compute Service (HCS) Container/VM Runtime API
// Disjoint Extended 16-Bit Handle Tag: 0xFF350000ULL (MICA_HCS_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtD3dc37Dx942HcsHcnOpMica(micant::abi::MicaD3dc37Dx942HcsHcnOpReq* req, uint32_t reqLen) noexcept;

namespace {

static uint64_t openHcsHandle(uint64_t kindVal) noexcept {
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
    req.magic = micant::abi::MICA_M122_MAGIC;
    req.op    = micant::abi::MICA_M122_OP_HCS_OPEN;
    req.val64 = kindVal;
    uint64_t st = NtD3dc37Dx942HcsHcnOpMica(&req, sizeof(req));
    return (st == 0ULL) ? req.handle : 0ULL;
}

static bool closeHcsHandle(void* h) noexcept {
    if (!h) return false;
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
    req.magic  = micant::abi::MICA_M122_MAGIC;
    req.op     = micant::abi::MICA_M122_OP_HCS_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(h);
    return NtD3dc37Dx942HcsHcnOpMica(&req, sizeof(req)) == 0ULL;
}

static void noteHcs(uint32_t arg0) noexcept {
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
    req.magic = micant::abi::MICA_M122_MAGIC;
    req.op    = micant::abi::MICA_M122_OP_HCS_NOTE;
    req.arg0  = arg0;
    (void)NtD3dc37Dx942HcsHcnOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) void* HcsCreateOperation(const void* /*context*/, void* /*callback*/) noexcept {
    return reinterpret_cast<void*>(openHcsHandle(1u));
}

__declspec(dllexport) void HcsCloseOperation(void* operation) noexcept {
    (void)closeHcsHandle(operation);
}

__declspec(dllexport) int32_t HcsCreateComputeSystem(
    const uint16_t* id, const uint16_t* configuration, void* /*operation*/,
    const void* /*securityDescriptor*/, void** computeSystem
) noexcept {
    if (!id || !configuration || !computeSystem) return static_cast<int32_t>(0x80070057u);
    uint64_t h = openHcsHandle(2u);
    if (!h) return static_cast<int32_t>(0x8007000Eu);
    *computeSystem = reinterpret_cast<void*>(h);
    return 0;
}

__declspec(dllexport) void HcsCloseComputeSystem(void* computeSystem) noexcept {
    (void)closeHcsHandle(computeSystem);
}

__declspec(dllexport) int32_t HcsStartComputeSystem(void* computeSystem, void* /*operation*/, const uint16_t* /*options*/) noexcept {
    if (!computeSystem) return static_cast<int32_t>(0x80070057u);
    noteHcs(3u);
    return 0;
}

__declspec(dllexport) int32_t HcsTerminateComputeSystem(void* computeSystem, void* /*operation*/, const uint16_t* /*options*/) noexcept {
    if (!computeSystem) return static_cast<int32_t>(0x80070057u);
    noteHcs(4u);
    return 0;
}

__declspec(dllexport) int32_t HcsWaitForOperationResult(void* operation, uint32_t /*timeoutMs*/, uint16_t** resultDocument) noexcept {
    if (resultDocument) *resultDocument = nullptr;
    if (!operation) return static_cast<int32_t>(0x80070057u);
    noteHcs(5u);
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
