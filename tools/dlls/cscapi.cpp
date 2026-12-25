// ============================================================================
// MicaNT: Sovereign System32 cscapi.dll (118th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes Offline Files (CSC) enable & status ops via
// ntdll!NtTbsWscDavCscOpMica. Binary-exact <cscapi.h> ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtTbsWscDavCscOpMica(
    micant::abi::MicaTbsWscDavCscOpReq* req,
    uint32_t reqLen
) noexcept;
}

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t OfflineFilesEnable(int32_t bEnable, int32_t* pbRebootRequired) noexcept {
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_CSC_SET_STATE;
    req.arg0  = (bEnable != 0) ? 1u : 0u;
    if (NtTbsWscDavCscOpMica(&req, sizeof(req)) != 0ULL) return 87u;
    if (pbRebootRequired) *pbRebootRequired = 0;
    return 0u; // ERROR_SUCCESS
}

__declspec(dllexport) uint32_t OfflineFilesQueryStatus(int32_t* pbActive, int32_t* pbEnabled) noexcept {
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_CSC_QUERY;
    if (NtTbsWscDavCscOpMica(&req, sizeof(req)) != 0ULL) return 87u;
    int32_t en = (req.result1 != 0u) ? 1 : 0;
    if (pbActive)  *pbActive  = en;
    if (pbEnabled) *pbEnabled = en;
    return 0u;
}

__declspec(dllexport) uint32_t OfflineFilesQueryStatusEx(
    int32_t* pbActive,
    int32_t* pbEnabled,
    int32_t* pbAvailable
) noexcept {
    uint32_t st = OfflineFilesQueryStatus(pbActive, pbEnabled);
    if (st == 0u && pbAvailable) *pbAvailable = 1;
    return st;
}

__declspec(dllexport) uint32_t OfflineFilesStart() noexcept {
    int32_t reboot = 0;
    return OfflineFilesEnable(1, &reboot);
}

} // extern "C"
