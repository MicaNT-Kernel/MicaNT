/**
 * @file unmod_dwm_dxgi_cxx23.cpp
 * @brief Unmodified Retail C++23 Desktop DWM + DXGI Utility (Milestone 79).
 *
 * Compiled with stock MinGW-w64 C++23 (`-std=c++23 -O2 -static-libstdc++ -static-libgcc -ldwmapi -ldxgi -luuid`)
 * with ZERO MicaNT headers! Dynamically imports `dwmapi.dll` (37th Known DLL) and
 * `dxgi.dll` (38th Known DLL) alongside UCRT API-Sets & `kernel32.dll`.
 *
 * Returns Exit Code 0x79 on 100% pass.
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef UNICODE
#define UNICODE
#endif

#include <windows.h>
#include <dwmapi.h>
#include <dxgi1_2.h>

#include <cstdint>
#include <cstring>
#include <iostream>

int main() {
    HWND fakeHwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x00079001u));
    HWND fakeSrc  = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x00079002u));

    // 1. DWM Composition, Dark Mode + Mica Backdrop, Margins, Timing, Flush & Thumbnails
    BOOL dwmEnabled = FALSE;
    HRESULT hrComp = DwmIsCompositionEnabled(&dwmEnabled);

    DWORD darkMode = 1u;
    DWORD micaBackdrop = 2u; // DWMSBT_MAINWINDOW (Mica)
    DWORD readDark = 0u, readMica = 0u;
    RECT extBounds{};
    MARGINS sheet = { -1, -1, -1, -1 };
    DWM_TIMING_INFO timing{};
    timing.cbSize = sizeof(timing);
    DWORD colorArgb = 0u;
    BOOL opaque = TRUE;

    bool dwmOk = SUCCEEDED(hrComp) && dwmEnabled == TRUE &&
                 SUCCEEDED(DwmSetWindowAttribute(fakeHwnd, static_cast<DWMWINDOWATTRIBUTE>(20), &darkMode, sizeof(darkMode))) &&
                 SUCCEEDED(DwmSetWindowAttribute(fakeHwnd, static_cast<DWMWINDOWATTRIBUTE>(38), &micaBackdrop, sizeof(micaBackdrop))) &&
                 SUCCEEDED(DwmGetWindowAttribute(fakeHwnd, static_cast<DWMWINDOWATTRIBUTE>(20), &readDark, sizeof(readDark))) &&
                 SUCCEEDED(DwmGetWindowAttribute(fakeHwnd, static_cast<DWMWINDOWATTRIBUTE>(38), &readMica, sizeof(readMica))) &&
                 readDark == 1u && readMica == 2u &&
                 SUCCEEDED(DwmGetWindowAttribute(fakeHwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &extBounds, sizeof(extBounds))) &&
                 (extBounds.right > extBounds.left) &&
                 SUCCEEDED(DwmExtendFrameIntoClientArea(fakeHwnd, &sheet)) &&
                 SUCCEEDED(DwmFlush()) &&
                 SUCCEEDED(DwmGetCompositionTimingInfo(fakeHwnd, &timing)) &&
                 timing.rateRefresh.uiNumerator == 60000u && timing.cRefresh >= 2u &&
                 SUCCEEDED(DwmGetColorizationColor(&colorArgb, &opaque)) &&
                 colorArgb != 0u;

    HTHUMBNAIL hThumb = nullptr;
    SIZE thumbSz{};
    DWM_THUMBNAIL_PROPERTIES tprops{};
    tprops.dwFlags  = DWM_TNP_VISIBLE | DWM_TNP_OPACITY | DWM_TNP_RECTDESTINATION;
    tprops.fVisible = TRUE;
    tprops.opacity  = 220u;
    tprops.rcDestination = { 10, 10, 410, 310 };
    bool thumbOk = SUCCEEDED(DwmRegisterThumbnail(fakeHwnd, fakeSrc, &hThumb)) && hThumb != nullptr &&
                   SUCCEEDED(DwmUpdateThumbnailProperties(hThumb, &tprops)) &&
                   SUCCEEDED(DwmQueryThumbnailSourceSize(hThumb, &thumbSz)) &&
                   thumbSz.cx == 800 && thumbSz.cy == 600 &&
                   SUCCEEDED(DwmUnregisterThumbnail(hThumb));

    // 2. DXGI Factory1 -> Adapter1 -> Output -> DisplayModeList -> WaitForVBlank -> SwapChain -> Surface Map/Present
    IDXGIFactory1* pFactory = nullptr;
    IDXGIAdapter1* pAdapter = nullptr;
    IDXGIOutput*   pOutput  = nullptr;
    IDXGISwapChain* pSc     = nullptr;
    IDXGISurface*  pSurf    = nullptr;

    DXGI_ADAPTER_DESC1 aDesc{};
    DXGI_OUTPUT_DESC   oDesc{};
    UINT modeCount = 0u;
    DXGI_MODE_DESC modes[4]{};
    UINT lastPres = 0u;
    UINT gopW = 0u, gopH = 0u;
    bool dxgiOk = false;

    if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&pFactory))) && pFactory) {
        IDXGIAdapter1* pMissing = nullptr;
        bool notFoundOk = (pFactory->EnumAdapters1(1u, &pMissing) == DXGI_ERROR_NOT_FOUND);
        if (notFoundOk && SUCCEEDED(pFactory->EnumAdapters1(0u, &pAdapter)) && pAdapter &&
            SUCCEEDED(pAdapter->GetDesc1(&aDesc)) && aDesc.VendorId == 0x1234u &&
            SUCCEEDED(pAdapter->EnumOutputs(0u, &pOutput)) && pOutput &&
            SUCCEEDED(pOutput->GetDesc(&oDesc)) && oDesc.AttachedToDesktop == TRUE) {
            gopW = static_cast<UINT>(oDesc.DesktopCoordinates.right - oDesc.DesktopCoordinates.left);
            gopH = static_cast<UINT>(oDesc.DesktopCoordinates.bottom - oDesc.DesktopCoordinates.top);
            bool modeOk = SUCCEEDED(pOutput->GetDisplayModeList(DXGI_FORMAT_B8G8R8A8_UNORM, 0u, &modeCount, nullptr)) &&
                          modeCount == 2u &&
                          SUCCEEDED(pOutput->GetDisplayModeList(DXGI_FORMAT_B8G8R8A8_UNORM, 0u, &modeCount, modes)) &&
                          modes[0].Width == 1920u && modes[0].Height == 1080u &&
                          SUCCEEDED(pOutput->WaitForVBlank());

            DXGI_SWAP_CHAIN_DESC scd{};
            scd.BufferDesc.Width  = 800u;
            scd.BufferDesc.Height = 600u;
            scd.BufferDesc.RefreshRate = { 60000u, 1000u };
            scd.BufferDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
            scd.SampleDesc.Count  = 1u;
            scd.BufferUsage       = DXGI_USAGE_RENDER_TARGET_OUTPUT;
            scd.BufferCount       = 2u;
            scd.OutputWindow      = fakeHwnd;
            scd.Windowed          = TRUE;
            scd.SwapEffect        = DXGI_SWAP_EFFECT_DISCARD;

            bool scOk = false;
            if (modeOk && SUCCEEDED(pFactory->CreateSwapChain(pFactory, &scd, &pSc)) && pSc) {
                if (SUCCEEDED(pSc->GetBuffer(0u, __uuidof(IDXGISurface), reinterpret_cast<void**>(&pSurf))) && pSurf) {
                    DXGI_SURFACE_DESC sdesc{};
                    DXGI_MAPPED_RECT mr{};
                    if (SUCCEEDED(pSurf->GetDesc(&sdesc)) && sdesc.Width == 800u && sdesc.Height == 600u &&
                        SUCCEEDED(pSurf->Map(&mr, DXGI_MAP_READ | DXGI_MAP_WRITE)) && mr.pBits != nullptr) {
                        *reinterpret_cast<uint32_t*>(mr.pBits) = 0xFF0078D4u;
                        pSurf->Unmap();
                        if (SUCCEEDED(pSc->Present(1u, 0u)) &&
                            SUCCEEDED(pSc->Present(1u, 0u)) &&
                            SUCCEEDED(pSc->GetLastPresentCount(&lastPres)) && lastPres == 2u &&
                            SUCCEEDED(pSc->ResizeBuffers(2u, 1280u, 720u, DXGI_FORMAT_B8G8R8A8_UNORM, 0u))) {
                            DXGI_SWAP_CHAIN_DESC resized{};
                            scOk = SUCCEEDED(pSc->GetDesc(&resized)) &&
                                   resized.BufferDesc.Width == 1280u && resized.BufferDesc.Height == 720u;
                        }
                    }
                    pSurf->Release();
                }
                pSc->Release();
            }
            dxgiOk = (gopW == 1920u && gopH == 1080u && modeOk && scOk);
            pOutput->Release();
        }
        if (pAdapter) pAdapter->Release();
        pFactory->Release();
    }

    if (!dwmOk || !thumbOk || !dxgiOk) {
        std::cout << "M79_UNMOD_DWM_DXGI FAIL dwm=" << dwmOk << " thumb=" << thumbOk << " dxgi=" << dxgiOk << "\n";
        return 1;
    }

    std::cout << "M79_UNMOD_DWM_DXGI: dwm=" << dwmEnabled
              << " dark=" << readDark << " mica=" << readMica
              << " gop=" << gopW << "x" << gopH
              << " modes=" << modeCount << " pres=" << lastPres << "\n";
    return 0x79;
}
