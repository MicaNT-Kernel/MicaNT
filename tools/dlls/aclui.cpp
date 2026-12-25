// ============================================================================
// MicaNT: Sovereign System32\aclui.dll (139th Known DLL — Milestone 107)
// Zero direct syscalls! Routes Security Property Page handles (0xFF070000ULL)
// through ntdll.dll!NtAclAdsClusTcOpMica (SSN 0x146).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtAclAdsClusTcOpMica(micant::abi::MicaAclAdsClusTcOpReq* req, uint32_t len) noexcept;
}

namespace {

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteAclEdit(uint32_t pageType) noexcept {
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M107_MAGIC;
    req.op    = micant::abi::MICA_M107_OP_ACL_EDIT_NOTE;
    req.arg0  = pageType;
    (void)NtAclAdsClusTcOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) void* CreateSecurityPage(void* psi) noexcept {
    if (!psi) return nullptr;
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M107_MAGIC;
    req.op    = micant::abi::MICA_M107_OP_ACL_CREATE_PAGE;
    req.arg0  = 1u;
    req.text[0] = 'a'; req.text[1] = 'c'; req.text[2] = 'l'; req.text[3] = '\0';
    if (NtAclAdsClusTcOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t EditSecurity(void* /*hwndOwner*/, void* psi) noexcept {
    noteAclEdit(0u);
    return psi ? 1 : 0;
}

__declspec(dllexport) int32_t EditSecurityAdvanced(void* /*hwndOwner*/, void* psi, uint32_t uSIPage) noexcept {
    noteAclEdit(uSIPage);
    return psi ? 0 : static_cast<int32_t>(0x80070057u); // S_OK / E_INVALIDARG
}

__declspec(dllexport) int32_t DllCanUnloadNow() noexcept {
    return 0; // S_OK
}

} // extern "C"
