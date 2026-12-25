// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\computestorage.dll (204th Known DLL!)
// Windows 10/11 Host Compute Storage (HCS Layer / VHD Overlay) API
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx941HcsStWhpWebAuthnOpMica(micant::abi::MicaDx941HcsStWhpWebAuthnOpReq* req, uint32_t reqLen) noexcept;

namespace {

static void noteHcsSt(uint32_t arg0) noexcept {
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic = micant::abi::MICA_M123_MAGIC;
    req.op    = micant::abi::MICA_M123_OP_HCSST_NOTE;
    req.arg0  = arg0;
    (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t HcsInitializeWritableLayer(
    const uint16_t* writableLayerPath, const uint16_t* layerData, const uint16_t* /*options*/
) noexcept {
    if (!writableLayerPath || !layerData) return static_cast<int32_t>(0x80070057u);
    noteHcsSt(1u);
    return 0;
}

__declspec(dllexport) int32_t HcsDestroyLayer(const uint16_t* layerPath) noexcept {
    if (!layerPath) return static_cast<int32_t>(0x80070057u);
    noteHcsSt(2u);
    return 0;
}

__declspec(dllexport) int32_t HcsImportLayer(
    const uint16_t* layerPath, const uint16_t* sourceFolderPath, const uint16_t* layerData
) noexcept {
    if (!layerPath || !sourceFolderPath || !layerData) return static_cast<int32_t>(0x80070057u);
    noteHcsSt(3u);
    return 0;
}

__declspec(dllexport) int32_t HcsExportLayer(
    const uint16_t* layerPath, const uint16_t* exportFolderPath, const uint16_t* layerData, const uint16_t* /*options*/
) noexcept {
    if (!layerPath || !exportFolderPath || !layerData) return static_cast<int32_t>(0x80070057u);
    noteHcsSt(4u);
    return 0;
}

__declspec(dllexport) int32_t HcsAttachLayerStorageFilter(
    const uint16_t* layerPath, const uint16_t* layerData
) noexcept {
    if (!layerPath || !layerData) return static_cast<int32_t>(0x80070057u);
    noteHcsSt(5u);
    return 0;
}

__declspec(dllexport) int32_t HcsDetachLayerStorageFilter(const uint16_t* layerPath) noexcept {
    if (!layerPath) return static_cast<int32_t>(0x80070057u);
    noteHcsSt(6u);
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
