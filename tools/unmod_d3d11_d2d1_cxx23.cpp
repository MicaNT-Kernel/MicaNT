// Unmodified Retail Windows C++23 Direct3D 11 + Direct2D 1.x Application
// Compiled with stock llvm-mingw clang++ (-std=c++23 -O2 -ld3d11 -ld2d1 -ldxgi -luuid).
// ZERO MicaNT headers. Genuine Win64 COM calls against System32\d3d11.dll & d2d1.dll.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dxgi.h>
#include <d3d11.h>
#include <d2d1.h>
#include <cmath>
#include <cstdio>
#include <cstdint>

struct VertexPosColor {
    float x, y, z;
    float r, g, b, a;
};

int main() {
    // 1. Direct3D 11 Device + DXGI SwapChain + BackBuffer RTV + Vertex Buffer + Clear + Draw + Present
    DXGI_SWAP_CHAIN_DESC scd{};
    scd.BufferDesc.Width                   = 64;
    scd.BufferDesc.Height                  = 64;
    scd.BufferDesc.RefreshRate.Numerator   = 60;
    scd.BufferDesc.RefreshRate.Denominator = 1;
    scd.BufferDesc.Format                  = DXGI_FORMAT_B8G8R8A8_UNORM;
    scd.SampleDesc.Count                   = 1;
    scd.BufferUsage                        = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scd.BufferCount                        = 2;
    scd.OutputWindow                       = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x00008001ULL));
    scd.Windowed                           = TRUE;
    scd.SwapEffect                         = DXGI_SWAP_EFFECT_DISCARD;

    const D3D_FEATURE_LEVEL reqFls[2] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    D3D_FEATURE_LEVEL gotFl = D3D_FEATURE_LEVEL_9_1;
    IDXGISwapChain*      pSc  = nullptr;
    ID3D11Device*        pDev = nullptr;
    ID3D11DeviceContext* pCtx = nullptr;

    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
        reqFls, 2, D3D11_SDK_VERSION,
        &scd, &pSc, &pDev, &gotFl, &pCtx
    );
    if (FAILED(hr) || !pSc || !pDev || !pCtx || gotFl < D3D_FEATURE_LEVEL_11_0) {
        std::printf("ERR_D3D11_CREATE hr=0x%08lX fl=0x%X\n", static_cast<unsigned long>(hr), static_cast<unsigned>(gotFl));
        return 1;
    }

    ID3D11Texture2D* pBackBuf = nullptr;
    hr = pSc->GetBuffer(0, __uuidof(ID3D11Texture2D), reinterpret_cast<void**>(&pBackBuf));
    if (FAILED(hr) || !pBackBuf) {
        std::printf("ERR_D3D11_GETBUF hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 2;
    }

    ID3D11RenderTargetView* pRtv = nullptr;
    hr = pDev->CreateRenderTargetView(pBackBuf, nullptr, &pRtv);
    if (FAILED(hr) || !pRtv) {
        std::printf("ERR_D3D11_RTV hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 3;
    }

    D3D11_BUFFER_DESC bd{};
    bd.ByteWidth      = sizeof(VertexPosColor) * 3;
    bd.Usage          = D3D11_USAGE_DYNAMIC;
    bd.BindFlags      = D3D11_BIND_VERTEX_BUFFER;
    bd.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;

    ID3D11Buffer* pVb = nullptr;
    hr = pDev->CreateBuffer(&bd, nullptr, &pVb);
    if (FAILED(hr) || !pVb) {
        std::printf("ERR_D3D11_VB hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 4;
    }

    D3D11_MAPPED_SUBRESOURCE mapped{};
    hr = pCtx->Map(pVb, 0, D3D11_MAP_WRITE_DISCARD, 0, &mapped);
    if (FAILED(hr) || !mapped.pData) {
        std::printf("ERR_D3D11_MAP hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 5;
    }
    auto* verts = static_cast<VertexPosColor*>(mapped.pData);
    verts[0] = {  0.0f,  0.5f, 0.0f, 1.0f, 0.0f, 0.0f, 1.0f };
    verts[1] = {  0.5f, -0.5f, 0.0f, 0.0f, 1.0f, 0.0f, 1.0f };
    verts[2] = { -0.5f, -0.5f, 0.0f, 0.0f, 0.0f, 1.0f, 1.0f };
    pCtx->Unmap(pVb, 0);

    D3D11_VIEWPORT vp{ 0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f };
    UINT stride = sizeof(VertexPosColor);
    UINT offset = 0;
    pCtx->OMSetRenderTargets(1, &pRtv, nullptr);
    pCtx->RSSetViewports(1, &vp);
    pCtx->IASetVertexBuffers(0, 1, &pVb, &stride, &offset);
    pCtx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);

    const float clearCol[4] = { 0.1f, 0.2f, 0.4f, 1.0f };
    pCtx->ClearRenderTargetView(pRtv, clearCol);
    pCtx->Draw(3, 0);
    pCtx->Flush();

    hr = pSc->Present(1, 0);
    UINT presCount = 0;
    pSc->GetLastPresentCount(&presCount);
    if (FAILED(hr) || presCount < 1) {
        std::printf("ERR_D3D11_PRESENT hr=0x%08lX pres=%u\n", static_cast<unsigned long>(hr), presCount);
        return 6;
    }

    pVb->Release();
    pRtv->Release();
    pBackBuf->Release();
    pSc->Release();
    pCtx->Release();
    pDev->Release();

    // 2. Direct2D 1.x Factory + Matrix Math + HwndRenderTarget + SolidColorBrush + Drawing
    ID2D1Factory* pD2dFac = nullptr;
    hr = D2D1CreateFactory(
        D2D1_FACTORY_TYPE_SINGLE_THREADED,
        __uuidof(ID2D1Factory),
        nullptr,
        reinterpret_cast<void**>(&pD2dFac)
    );
    if (FAILED(hr) || !pD2dFac) {
        std::printf("ERR_D2D1_FAC hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 7;
    }

    D2D1_MATRIX_3X2_F rot{};
    D2D1MakeRotateMatrix(90.0f, D2D1_POINT_2F{ 32.0f, 32.0f }, &rot);
    BOOL isInv = D2D1IsMatrixInvertible(&rot);
    BOOL didInv = D2D1InvertMatrix(&rot);
    if (!isInv || !didInv || std::fabs(rot.m12 + 1.0f) > 0.05f) {
        std::printf("ERR_D2D1_ROT inv=%d did=%d m12=%.3f\n", isInv, didInv, rot.m12);
        return 8;
    }

    D2D1_RENDER_TARGET_PROPERTIES rtProps{};
    rtProps.type                  = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    rtProps.pixelFormat.format    = DXGI_FORMAT_B8G8R8A8_UNORM;
    rtProps.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    rtProps.dpiX                  = 96.0f;
    rtProps.dpiY                  = 96.0f;

    D2D1_HWND_RENDER_TARGET_PROPERTIES hwndProps{};
    hwndProps.hwnd           = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x00008002ULL));
    hwndProps.pixelSize      = D2D1_SIZE_U{ 64, 64 };
    hwndProps.presentOptions = D2D1_PRESENT_OPTIONS_NONE;

    ID2D1HwndRenderTarget* pRt = nullptr;
    hr = pD2dFac->CreateHwndRenderTarget(&rtProps, &hwndProps, &pRt);
    if (FAILED(hr) || !pRt) {
        std::printf("ERR_D2D1_RT hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 9;
    }

    D2D1_SIZE_U pxSz = pRt->GetPixelSize();
    D2D1_SIZE_F dipSz = pRt->GetSize();
    if (pxSz.width != 64 || pxSz.height != 64 || std::fabs(dipSz.width - 64.0f) > 0.1f) {
        std::printf("ERR_D2D1_SZ px=%ux%u dip=%.1fx%.1f\n", pxSz.width, pxSz.height, dipSz.width, dipSz.height);
        return 10;
    }

    ID2D1SolidColorBrush* pBrush = nullptr;
    D2D1_COLOR_F accent{ 0.2f, 0.8f, 0.9f, 1.0f };
    hr = pRt->CreateSolidColorBrush(&accent, nullptr, &pBrush);
    if (FAILED(hr) || !pBrush) {
        std::printf("ERR_D2D1_BRUSH hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 11;
    }
    D2D1_COLOR_F gotCol = pBrush->GetColor();
    if (std::fabs(gotCol.g - 0.8f) > 0.01f) {
        std::printf("ERR_D2D1_COL g=%.3f\n", gotCol.g);
        return 12;
    }

    D2D1_COLOR_F bg{ 0.05f, 0.08f, 0.12f, 1.0f };
    D2D1_RECT_F rc{ 8.0f, 8.0f, 56.0f, 56.0f };
    D2D1_ELLIPSE el{ D2D1_POINT_2F{ 32.0f, 32.0f }, 16.0f, 12.0f };
    D2D1_MATRIX_3X2_F ident{ 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };

    pRt->BeginDraw();
    pRt->Clear(&bg);
    pRt->SetTransform(&ident);
    pRt->FillRectangle(&rc, pBrush);
    pRt->DrawRectangle(&rc, pBrush, 1.0f, nullptr);
    pRt->DrawLine(D2D1_POINT_2F{ 2.0f, 2.0f }, D2D1_POINT_2F{ 62.0f, 62.0f }, pBrush, 1.0f, nullptr);
    pRt->FillEllipse(&el, pBrush);
    hr = pRt->EndDraw(nullptr, nullptr);
    if (FAILED(hr)) {
        std::printf("ERR_D2D1_ENDDRAW hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 13;
    }

    pBrush->Release();
    pRt->Release();
    pD2dFac->Release();

    std::printf("UNMOD_D3D11_D2D1_OK fl=0x%X pres=%u sz=%ux%u rotInv=%d\n",
                static_cast<unsigned>(gotFl), presCount, pxSz.width, pxSz.height, didInv);
    return 0x80;
}
