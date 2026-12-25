// ============================================================================
// MicaNT: Sovereign System32 oledlg.dll (111th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes all executive accounting via ntdll!NtOleRtMgmtSrOpMica.
// Binary-exact Windows x64 <oledlg.h> ABI (OLEUIINSERTOBJECTW/A = 176 B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtOleRtMgmtSrOpMica(
    micant::abi::MicaOleRtMgmtSrOpReq* req,
    uint32_t reqLen
) noexcept;
}

namespace {

inline constexpr uint32_t MICA_OLEUI_OK          = 1u;
inline constexpr uint32_t MICA_OLEUI_ERR_STRUCT  = 101u;

struct OleGuid16 {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t  d4[8];
};

struct OleUiInsertObjectCommon {
    uint32_t  cbStruct;
    uint32_t  dwFlags;
    void*     hWndOwner;
    const void* lpszCaption;
    void*     lpfnHook;
    intptr_t  lCustData;
    void*     hInstance;
    const void* lpszTemplate;
    void*     hResource;
    OleGuid16 clsid;
    void*     lpszFile;
    uint32_t  cchFile;
    uint32_t  cClsidExclude;
    OleGuid16* lpClsidExclude;
    OleGuid16 iid;
    uint32_t  oleRender;
    void*     lpFormatEtc;
    void*     lpIOleClientSite;
    void*     lpIStorage;
    void**    ppvObj;
    int32_t   sc;
    void*     hMetaPict;
};
static_assert(sizeof(OleUiInsertObjectCommon) == 176u, "OLEUIINSERTOBJECT must be 176 bytes");

struct OleUiBusyCommon {
    uint32_t  cbStruct;
    uint32_t  dwFlags;
    void*     hWndOwner;
    const void* lpszCaption;
    void*     lpfnHook;
    intptr_t  lCustData;
    void*     hInstance;
    const void* lpszTemplate;
    void*     hResource;
    void*     hTask;
    void**    lphWndDialog;
};

void noteOleDlgOp(uint32_t tag) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_OLEDLG_NOTE;
    req.arg0  = tag;
    (void)NtOleRtMgmtSrOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t OleUIInsertObjectW(OleUiInsertObjectCommon* lpIO) noexcept {
    if (!lpIO || lpIO->cbStruct < sizeof(OleUiInsertObjectCommon)) return MICA_OLEUI_ERR_STRUCT;
    noteOleDlgOp(1u);
    if (lpIO->clsid.d1 == 0u && lpIO->clsid.d2 == 0u) {
        lpIO->clsid.d1 = 0x4D494341u; // 'MICA'
        lpIO->clsid.d2 = 0x0100u;
        lpIO->clsid.d3 = 0x4E54u;
    }
    lpIO->sc = 0; // S_OK
    return MICA_OLEUI_OK;
}

__declspec(dllexport) uint32_t OleUIInsertObjectA(OleUiInsertObjectCommon* lpIO) noexcept {
    return OleUIInsertObjectW(lpIO);
}

__declspec(dllexport) int32_t OleUIAddVerbMenuW(
    void* /*lpOleObj*/,
    const uint16_t* /*lpszShortType*/,
    void* hMenu,
    uint32_t /*uPos*/,
    uint32_t /*uIDVerbMin*/,
    uint32_t /*uIDVerbMax*/,
    int32_t /*bAddConvert*/,
    uint32_t /*idConvert*/,
    void** lphMenu
) noexcept {
    noteOleDlgOp(2u);
    if (lphMenu) *lphMenu = hMenu ? hMenu : reinterpret_cast<void*>(0x1000100ULL);
    return 1;
}

__declspec(dllexport) int32_t OleUIAddVerbMenuA(
    void* lpOleObj,
    const char* /*lpszShortType*/,
    void* hMenu,
    uint32_t uPos,
    uint32_t uIDVerbMin,
    uint32_t uIDVerbMax,
    int32_t bAddConvert,
    uint32_t idConvert,
    void** lphMenu
) noexcept {
    return OleUIAddVerbMenuW(lpOleObj, nullptr, hMenu, uPos, uIDVerbMin, uIDVerbMax, bAddConvert, idConvert, lphMenu);
}

__declspec(dllexport) int32_t OleUICanConvertOrActivateAs(
    const OleGuid16* rClsid,
    int32_t fIsLinkedObject,
    uint16_t /*wFormat*/
) noexcept {
    noteOleDlgOp(3u);
    return (rClsid != nullptr && fIsLinkedObject == 0) ? 1 : 0;
}

__declspec(dllexport) uint32_t OleUIBusyW(OleUiBusyCommon* lpBZ) noexcept {
    if (!lpBZ || lpBZ->cbStruct < 40u) return MICA_OLEUI_ERR_STRUCT;
    noteOleDlgOp(4u);
    return MICA_OLEUI_OK;
}

__declspec(dllexport) uint32_t OleUIBusyA(OleUiBusyCommon* lpBZ) noexcept {
    return OleUIBusyW(lpBZ);
}

__declspec(dllexport) uint32_t OleUIChangeIconW(void* lpCI) noexcept {
    if (!lpCI) return MICA_OLEUI_ERR_STRUCT;
    noteOleDlgOp(5u);
    return MICA_OLEUI_OK;
}

} // extern "C"
