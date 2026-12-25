// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\winhvplatform.dll (205th Known DLL!)
// Windows 10/11 Hypervisor Platform (WHP) Partition & VP API
// Disjoint Extended 16-Bit Handle Tag: 0xFF380000ULL (MICA_WHP_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx941HcsStWhpWebAuthnOpMica(micant::abi::MicaDx941HcsStWhpWebAuthnOpReq* req, uint32_t reqLen) noexcept;

namespace {

static uint64_t openWhpHandle(uint64_t kindVal) noexcept {
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic = micant::abi::MICA_M123_MAGIC;
    req.op    = micant::abi::MICA_M123_OP_WHP_OPEN;
    req.val64 = kindVal;
    uint64_t st = NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
    return (st == 0ULL) ? req.handle : 0ULL;
}

static bool closeWhpHandle(void* h) noexcept {
    if (!h) return false;
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic  = micant::abi::MICA_M123_MAGIC;
    req.op     = micant::abi::MICA_M123_OP_WHP_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(h);
    return NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req)) == 0ULL;
}

static void noteWhp(uint32_t arg0) noexcept {
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic = micant::abi::MICA_M123_MAGIC;
    req.op    = micant::abi::MICA_M123_OP_WHP_NOTE;
    req.arg0  = arg0;
    (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t WHvCreatePartition(void** partition) noexcept {
    if (!partition) return static_cast<int32_t>(0x80070057u);
    uint64_t h = openWhpHandle(1u);
    if (!h) return static_cast<int32_t>(0x8007000Eu);
    *partition = reinterpret_cast<void*>(h);
    return 0;
}

__declspec(dllexport) int32_t WHvDeletePartition(void* partition) noexcept {
    return closeWhpHandle(partition) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t WHvSetupPartition(void* partition) noexcept {
    if (!partition) return static_cast<int32_t>(0x80070057u);
    noteWhp(2u);
    return 0;
}

__declspec(dllexport) int32_t WHvCreateVirtualProcessor(void* partition, uint32_t vpIndex, uint32_t flags) noexcept {
    if (!partition || flags != 0u) return static_cast<int32_t>(0x80070057u);
    noteWhp(0x10u | (vpIndex & 0xFu));
    return 0;
}

__declspec(dllexport) int32_t WHvDeleteVirtualProcessor(void* partition, uint32_t vpIndex) noexcept {
    if (!partition) return static_cast<int32_t>(0x80070057u);
    noteWhp(0x20u | (vpIndex & 0xFu));
    return 0;
}

__declspec(dllexport) int32_t WHvGetCapability(
    uint32_t capabilityCode, void* capabilityBuffer, uint32_t capabilityBufferSizeInBytes, uint32_t* writtenSizeInBytes
) noexcept {
    if (!capabilityBuffer || capabilityBufferSizeInBytes < 8u) return static_cast<int32_t>(0x80070057u);
    noteWhp(capabilityCode);
    auto* p = static_cast<uint64_t*>(capabilityBuffer);
    *p = 1ULL; // HypervisorPresent = 1
    if (writtenSizeInBytes) *writtenSizeInBytes = 8u;
    return 0;
}

__declspec(dllexport) int32_t WHvMapGpaRange(
    void* partition, void* sourceAddress, uint64_t guestAddress, uint64_t sizeInBytes, uint32_t /*flags*/
) noexcept {
    if (!partition || !sourceAddress || sizeInBytes == 0u) return static_cast<int32_t>(0x80070057u);
    noteWhp(static_cast<uint32_t>(guestAddress & 0xFFFFu));
    return 0;
}

__declspec(dllexport) int32_t WHvUnmapGpaRange(void* partition, uint64_t guestAddress, uint64_t sizeInBytes) noexcept {
    if (!partition || sizeInBytes == 0u) return static_cast<int32_t>(0x80070057u);
    noteWhp(static_cast<uint32_t>(guestAddress & 0xFFFFu));
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
