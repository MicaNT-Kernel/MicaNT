// ============================================================================
// MicaNT: Sovereign System32\compstui.dll (144th Known DLL — Milestone 108)
// Zero direct syscalls! Implements Common Property Sheet UI entry points and
// per-HWND CPSUI user-data table routed through ntdll!NtWsCpsWskMfrwOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtWsCpsWskMfrwOpMica(micant::abi::MicaWsCpsWskMfrwOpReq* req, uint32_t len) noexcept;
}

namespace {

struct CpsUserSlot {
    void*     hwnd;
    uintptr_t data;
};
constexpr size_t MAX_CPS_SLOTS = 16u;
CpsUserSlot g_cpsSlots[MAX_CPS_SLOTS]{};

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteCps() noexcept {
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M108_MAGIC;
    req.op    = micant::abi::MICA_M108_OP_CPS_NOTE;
    (void)NtWsCpsWskMfrwOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t CommonPropertySheetUIW(
    void* /*hWndOwner*/, void* /*pfnPropSheetUI*/, intptr_t /*lParam*/, uint32_t* pResult
) noexcept {
    noteCps();
    if (pResult) *pResult = 1u; // CPSUI_OK
    return 1;
}

__declspec(dllexport) int32_t CommonPropertySheetUIA(
    void* /*hWndOwner*/, void* /*pfnPropSheetUI*/, intptr_t /*lParam*/, uint32_t* pResult
) noexcept {
    noteCps();
    if (pResult) *pResult = 1u; // CPSUI_OK
    return 1;
}

__declspec(dllexport) int32_t SetCPSUIUserData(void* hDlg, uintptr_t cpsuiUserData) noexcept {
    noteCps();
    for (size_t i = 0; i < MAX_CPS_SLOTS; ++i) {
        if (g_cpsSlots[i].hwnd == hDlg) { g_cpsSlots[i].data = cpsuiUserData; return 1; }
    }
    for (size_t i = 0; i < MAX_CPS_SLOTS; ++i) {
        if (g_cpsSlots[i].hwnd == nullptr && g_cpsSlots[i].data == 0u) {
            g_cpsSlots[i].hwnd = hDlg;
            g_cpsSlots[i].data = cpsuiUserData;
            return 1;
        }
    }
    g_cpsSlots[0].hwnd = hDlg;
    g_cpsSlots[0].data = cpsuiUserData;
    return 1;
}

__declspec(dllexport) uintptr_t GetCPSUIUserData(void* hDlg) noexcept {
    noteCps();
    for (size_t i = 0; i < MAX_CPS_SLOTS; ++i) {
        if (g_cpsSlots[i].hwnd == hDlg) return g_cpsSlots[i].data;
    }
    return 0u;
}

} // extern "C"
