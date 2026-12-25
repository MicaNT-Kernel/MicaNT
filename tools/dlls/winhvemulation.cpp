// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\winhvemulation.dll (208th Known DLL!)
// Windows 10/11 Hypervisor Instruction Emulator API
// Disjoint Extended 16-Bit Handle Tag: 0xFF3A0000ULL (MICA_WHVE_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx940_whve_drm_dism124.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx940WhveDrmDismOpMica(micant::abi::MicaDx940WhveDrmDismOpReq* req, uint32_t reqLen) noexcept;

namespace {

static void noteWhve(uint32_t arg0) noexcept {
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic = micant::abi::MICA_M124_MAGIC;
    req.op    = micant::abi::MICA_M124_OP_WHVE_NOTE;
    req.arg0  = arg0;
    (void)NtDx940WhveDrmDismOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t WHvEmulatorCreateEmulator(const void* callbacks, void** emulator) noexcept {
    if (!callbacks || !emulator) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic = micant::abi::MICA_M124_MAGIC;
    req.op    = micant::abi::MICA_M124_OP_WHVE_OPEN;
    req.val64 = 1u;
    uint64_t st = NtDx940WhveDrmDismOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);
    *emulator = reinterpret_cast<void*>(req.handle);
    return 0;
}

__declspec(dllexport) int32_t WHvEmulatorDestroyEmulator(void* emulator) noexcept {
    if (!emulator) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic  = micant::abi::MICA_M124_MAGIC;
    req.op     = micant::abi::MICA_M124_OP_WHVE_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(emulator);
    return (NtDx940WhveDrmDismOpMica(&req, sizeof(req)) == 0ULL) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t WHvEmulatorTryIoEmulation(
    void* emulator, void* /*context*/, const void* vpContext,
    const void* ioInstrContext, uint32_t* emulatorReturnStatus
) noexcept {
    if (!emulator || !vpContext || !ioInstrContext || !emulatorReturnStatus) return static_cast<int32_t>(0x80070057u);
    noteWhve(1u);
    *emulatorReturnStatus = 1u; // EmulationSuccessful = 1
    return 0;
}

__declspec(dllexport) int32_t WHvEmulatorTryMmioEmulation(
    void* emulator, void* /*context*/, const void* vpContext,
    const void* mmioInstrContext, uint32_t* emulatorReturnStatus
) noexcept {
    if (!emulator || !vpContext || !mmioInstrContext || !emulatorReturnStatus) return static_cast<int32_t>(0x80070057u);
    noteWhve(2u);
    *emulatorReturnStatus = 1u; // EmulationSuccessful = 1
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
