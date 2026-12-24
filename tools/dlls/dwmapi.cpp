/**
 * @file dwmapi.cpp
 * @brief Sovereign Windows NT x64 Desktop Window Manager API DLL
 *        (C:\Windows\System32\dwmapi.dll, 37th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll via PE32+ IAT, backed by Ring-0
 * BareMetalDwmDxgi79Engine (SSN 0x10E) with binary-exact 1-byte packed <dwmapi.h>
 * structures and per-PID 0x6C DWM Thumbnail handle auto-reclamation.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dwm_dxgi79.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDwmDxgiOpMica(micant::abi::MicaDwmDxgiOpReq* req, uint32_t reqLen) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

static constexpr int32_t HR_S_OK         = 0;
static constexpr int32_t HR_E_POINTER    = static_cast<int32_t>(0x80004003u);
static constexpr int32_t HR_E_INVALIDARG = static_cast<int32_t>(0x80070057u);

// Canonical <dwmapi.h> uses 1-byte packing (verified: MARGINS=16, DWM_BLURBEHIND=20,
// DWM_THUMBNAIL_PROPERTIES=45, DWM_TIMING_INFO=292)
#pragma pack(push, 1)

struct Win64Margins {
    int32_t cxLeftWidth;
    int32_t cxRightWidth;
    int32_t cyTopHeight;
    int32_t cyBottomHeight;
};
static_assert(sizeof(Win64Margins) == 16);

struct Win64Rect {
    int32_t left, top, right, bottom;
};
static_assert(sizeof(Win64Rect) == 16);

struct Win64Size {
    int32_t cx, cy;
};
static_assert(sizeof(Win64Size) == 8);

struct Win64DwmBlurBehind {
    uint32_t dwFlags;
    int32_t  fEnable;
    void*    hRgnBlur;
    int32_t  fTransitionOnMaximized;
};
static_assert(sizeof(Win64DwmBlurBehind) == 20);

struct Win64DwmThumbProps {
    uint32_t  dwFlags;
    Win64Rect rcDestination;
    Win64Rect rcSource;
    uint8_t   opacity;
    int32_t   fVisible;
    int32_t   fSourceClientAreaOnly;
};
static_assert(sizeof(Win64DwmThumbProps) == 45);

struct Win64UnsignedRatio {
    uint32_t uiNumerator;
    uint32_t uiDenominator;
};

struct Win64DwmTimingInfo {
    uint32_t           cbSize;             // offset 0
    Win64UnsignedRatio rateRefresh;        // offset 4
    uint64_t           qpcRefreshPeriod;   // offset 12
    Win64UnsignedRatio rateCompose;        // offset 20
    uint64_t           qpcVBlank;          // offset 28
    uint64_t           cRefresh;           // offset 36
    uint8_t            rest[248];          // offsets 44..291
};
static_assert(sizeof(Win64DwmTimingInfo) == 292);

#pragma pack(pop)

static uint32_t CallRing0(micant::abi::MicaDwmDxgiOpReq& req) noexcept {
    uint64_t st = NtDwmDxgiOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) return 0x80070057u;
    return req.status;
}

} // namespace

__declspec(dllexport) int32_t DwmIsCompositionEnabled(int32_t* pfEnabled) noexcept {
    if (!pfEnabled) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op = micant::abi::MICA_DD_OP_DWM_QUERY_ENABLED;
    if (CallRing0(req) != 0u) return HR_E_INVALIDARG;
    *pfEnabled = (req.val32 != 0u) ? 1 : 0;
    return HR_S_OK;
}

__declspec(dllexport) int32_t DwmEnableComposition(uint32_t /*uCompositionAction*/) noexcept {
    return HR_S_OK; // Always enabled on Windows 8+/10/11 & MicaNT
}

__declspec(dllexport) int32_t DwmSetWindowAttribute(
    void* hwnd,
    uint32_t dwAttribute,
    const void* pvAttribute,
    uint32_t cbAttribute
) noexcept {
    if (!hwnd || !pvAttribute || cbAttribute < sizeof(uint32_t)) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DWM_SET_ATTR;
    req.hwnd   = reinterpret_cast<uint64_t>(hwnd);
    req.param1 = dwAttribute;
    req.val32  = *static_cast<const uint32_t*>(pvAttribute);
    return static_cast<int32_t>(CallRing0(req));
}

__declspec(dllexport) int32_t DwmGetWindowAttribute(
    void* hwnd,
    uint32_t dwAttribute,
    void* pvAttribute,
    uint32_t cbAttribute
) noexcept {
    if (!hwnd || !pvAttribute) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DWM_GET_ATTR;
    req.hwnd   = reinterpret_cast<uint64_t>(hwnd);
    req.param1 = dwAttribute;
    uint32_t hr = CallRing0(req);
    if (hr != 0u) return static_cast<int32_t>(hr);
    if (dwAttribute == 9u /*DWMWA_EXTENDED_FRAME_BOUNDS*/) {
        if (cbAttribute < sizeof(Win64Rect)) return HR_E_INVALIDARG;
        auto* rc = static_cast<Win64Rect*>(pvAttribute);
        rc->left   = req.mLeft;
        rc->top    = req.mTop;
        rc->right  = req.mRight;
        rc->bottom = req.mBottom;
        return HR_S_OK;
    }
    if (cbAttribute < sizeof(uint32_t)) return HR_E_INVALIDARG;
    *static_cast<uint32_t*>(pvAttribute) = req.val32;
    return HR_S_OK;
}

__declspec(dllexport) int32_t DwmExtendFrameIntoClientArea(
    void* hwnd,
    const Win64Margins* pMarInset
) noexcept {
    if (!hwnd || !pMarInset) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op      = micant::abi::MICA_DD_OP_DWM_EXTEND_FRAME;
    req.hwnd    = reinterpret_cast<uint64_t>(hwnd);
    req.mLeft   = pMarInset->cxLeftWidth;
    req.mRight  = pMarInset->cxRightWidth;
    req.mTop    = pMarInset->cyTopHeight;
    req.mBottom = pMarInset->cyBottomHeight;
    return static_cast<int32_t>(CallRing0(req));
}

__declspec(dllexport) int32_t DwmEnableBlurBehindWindow(
    void* hwnd,
    const Win64DwmBlurBehind* pBlurBehind
) noexcept {
    if (!hwnd || !pBlurBehind) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op    = micant::abi::MICA_DD_OP_DWM_BLUR_BEHIND;
    req.hwnd  = reinterpret_cast<uint64_t>(hwnd);
    req.val32 = pBlurBehind->fEnable ? 1u : 0u;
    return static_cast<int32_t>(CallRing0(req));
}

__declspec(dllexport) int32_t DwmGetCompositionTimingInfo(
    void* /*hwnd*/,
    Win64DwmTimingInfo* pTimingInfo
) noexcept {
    if (!pTimingInfo || pTimingInfo->cbSize != sizeof(Win64DwmTimingInfo)) return HR_E_INVALIDARG;
    micant::abi::MicaDwmTimingReply rep{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DWM_TIMING_FLUSH;
    req.param1      = 0u;
    req.outBufVa    = reinterpret_cast<uint64_t>(&rep);
    req.outBufBytes = sizeof(rep);
    if (CallRing0(req) != 0u) return HR_E_INVALIDARG;

    memset(pTimingInfo, 0, sizeof(*pTimingInfo));
    pTimingInfo->cbSize                    = sizeof(Win64DwmTimingInfo);
    pTimingInfo->rateRefresh.uiNumerator   = rep.rateRefreshNum;
    pTimingInfo->rateRefresh.uiDenominator = rep.rateRefreshDen;
    pTimingInfo->qpcRefreshPeriod          = rep.qpcRefreshPeriod;
    pTimingInfo->rateCompose.uiNumerator   = rep.rateRefreshNum;
    pTimingInfo->rateCompose.uiDenominator = rep.rateRefreshDen;
    pTimingInfo->qpcVBlank                 = rep.qpcVBlank;
    pTimingInfo->cRefresh                  = rep.cRefresh;
    return HR_S_OK;
}

__declspec(dllexport) int32_t DwmFlush() noexcept {
    micant::abi::MicaDwmTimingReply rep{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DWM_TIMING_FLUSH;
    req.param1      = 1u;
    req.outBufVa    = reinterpret_cast<uint64_t>(&rep);
    req.outBufBytes = sizeof(rep);
    return static_cast<int32_t>(CallRing0(req));
}

__declspec(dllexport) int32_t DwmGetColorizationColor(
    uint32_t* pcrColorization,
    int32_t* pfOpaqueBlend
) noexcept {
    if (!pcrColorization || !pfOpaqueBlend) return HR_E_INVALIDARG;
    micant::abi::MicaDwmTimingReply rep{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DWM_TIMING_FLUSH;
    req.param1      = 0u;
    req.outBufVa    = reinterpret_cast<uint64_t>(&rep);
    req.outBufBytes = sizeof(rep);
    if (CallRing0(req) != 0u) return HR_E_INVALIDARG;
    *pcrColorization = rep.colorizationArgb;
    *pfOpaqueBlend   = rep.opaqueBlend ? 1 : 0;
    return HR_S_OK;
}

__declspec(dllexport) int32_t DwmDefWindowProc(
    void* /*hWnd*/, uint32_t /*msg*/, uint64_t /*wParam*/, int64_t /*lParam*/, int64_t* plResult
) noexcept {
    if (plResult) *plResult = 0;
    return 0; // FALSE: let caller's DefWindowProc handle standard messages
}

__declspec(dllexport) int32_t DwmRegisterThumbnail(
    void* hwndDestination,
    void* hwndSource,
    void** phThumbnailId
) noexcept {
    if (!phThumbnailId) return HR_E_POINTER;
    *phThumbnailId = nullptr;
    if (!hwndDestination || !hwndSource) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op    = micant::abi::MICA_DD_OP_DWM_THUMB_REGISTER;
    req.hwnd  = reinterpret_cast<uint64_t>(hwndDestination);
    req.hwnd2 = reinterpret_cast<uint64_t>(hwndSource);
    uint32_t hr = CallRing0(req);
    if (hr != 0u) return static_cast<int32_t>(hr);
    *phThumbnailId = reinterpret_cast<void*>(req.handle);
    return HR_S_OK;
}

__declspec(dllexport) int32_t DwmUpdateThumbnailProperties(
    void* hThumbnailId,
    const Win64DwmThumbProps* ptnProperties
) noexcept {
    if (!hThumbnailId || !ptnProperties) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op      = micant::abi::MICA_DD_OP_DWM_THUMB_UPDATE;
    req.handle  = reinterpret_cast<uint64_t>(hThumbnailId);
    req.param1  = ptnProperties->fVisible ? 1u : 0u;
    req.param2  = ptnProperties->opacity;
    req.mLeft   = ptnProperties->rcDestination.left;
    req.mTop    = ptnProperties->rcDestination.top;
    req.mRight  = ptnProperties->rcDestination.right;
    req.mBottom = ptnProperties->rcDestination.bottom;
    return static_cast<int32_t>(CallRing0(req));
}

__declspec(dllexport) int32_t DwmQueryThumbnailSourceSize(
    void* hThumbnail,
    Win64Size* pSize
) noexcept {
    if (!hThumbnail || !pSize) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DWM_THUMB_QUERY_SZ;
    req.handle = reinterpret_cast<uint64_t>(hThumbnail);
    uint32_t hr = CallRing0(req);
    if (hr != 0u) return static_cast<int32_t>(hr);
    pSize->cx = static_cast<int32_t>(req.param1);
    pSize->cy = static_cast<int32_t>(req.param2);
    return HR_S_OK;
}

__declspec(dllexport) int32_t DwmUnregisterThumbnail(void* hThumbnailId) noexcept {
    if (!hThumbnailId) return HR_E_INVALIDARG;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DWM_THUMB_UNREG;
    req.handle = reinterpret_cast<uint64_t>(hThumbnailId);
    return static_cast<int32_t>(CallRing0(req));
}

} // extern "C"
