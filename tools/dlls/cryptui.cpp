// ============================================================================
// MicaNT: Sovereign System32 Known DLL #108 — cryptui.dll (Crypto UI Wizard)
// (tools/dlls/cryptui.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtGdipCuiT2eFrepOpMica).
// Exact Win64 ABI parity with <cryptuiapi.h> (CRYPTUI_WIZ_IMPORT_SRC_INFO=32B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtGdipCuiT2eFrepOpMica(
    micant::abi::MicaGdipCuiT2eFrepOpReq* req,
    uint32_t reqLen
) noexcept;

struct CRYPTUI_WIZ_IMPORT_SRC_INFO_ABI {
    uint32_t    dwSize;
    uint32_t    dwSubjectChoice;
    const void* pSubject;
    uint32_t    dwFlags;
    uint32_t    pad0;
    const void* pwszPassword;
};
static_assert(sizeof(CRYPTUI_WIZ_IMPORT_SRC_INFO_ABI) == 32u, "CRYPTUI_WIZ_IMPORT_SRC_INFO must be 32 bytes");

__declspec(dllexport) int32_t CryptUIWizImport(
    uint32_t                               dwFlags,
    void*                                  /*hwndParent*/,
    const uint16_t*                        /*pwszWizardTitle*/,
    const CRYPTUI_WIZ_IMPORT_SRC_INFO_ABI* pImportSrc,
    void*                                  /*hDestCertStore*/
) noexcept {
    if (!pImportSrc || pImportSrc->dwSize < sizeof(CRYPTUI_WIZ_IMPORT_SRC_INFO_ABI) || !pImportSrc->pSubject) {
        return 0;
    }
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op     = micant::abi::MICA_M99_OP_CUI_NOTE_OP;
    req.param1 = dwFlags;
    req.param2 = pImportSrc->dwSubjectChoice;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 1;
}

__declspec(dllexport) int32_t CryptUIDlgViewContext(
    uint32_t        dwContextType,
    const void*     pvContext,
    void*           /*hwnd*/,
    const uint16_t* /*pwszTitle*/,
    uint32_t        dwFlags,
    void*           /*pvReserved*/
) noexcept {
    if (!pvContext || dwContextType == 0u) return 0;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op     = micant::abi::MICA_M99_OP_CUI_NOTE_OP;
    req.param1 = dwContextType;
    req.param2 = dwFlags;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 1;
}

__declspec(dllexport) const void* CryptUIDlgSelectCertificateFromStore(
    void*           hCertStore,
    void*           /*hwnd*/,
    const uint16_t* /*pwszTitle*/,
    const uint16_t* /*pwszDisplayString*/,
    uint32_t        /*dwDontUseColumn*/,
    uint32_t        /*dwFlags*/,
    void*           /*pvReserved*/
) noexcept {
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op = micant::abi::MICA_M99_OP_CUI_NOTE_OP;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return hCertStore;
}

__declspec(dllexport) int32_t CryptUIDlgCertMgr(const void* pInfo) noexcept {
    if (!pInfo) return 0;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op = micant::abi::MICA_M99_OP_CUI_NOTE_OP;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 1;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept { return 1; }

} // extern "C"
