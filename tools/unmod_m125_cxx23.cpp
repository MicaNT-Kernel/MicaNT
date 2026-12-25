// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility for Milestone 125 (214 DLLs!)
// Links against REAL upstream llvm-mingw import libraries:
//   -ld3dx9_39 -lwslapi -lxapofx1_5 -lx3daudio1_7 -luuid
// Exercises ALL 4 new Sovereign Known System32 DLLs (211th..214th)!
// -Wall -Wextra -Werror clean.
// ============================================================================

#include <windows.h>
#include <initguid.h>
#include <d3dx9.h>
#include <wslapi.h>
#include <xapofx.h>
extern "C" {
#include <x3daudio.h>
}
#include <cstdio>

extern "C" HRESULT __cdecl CreateFX(REFCLSID clsid, IUnknown** pEffect);

int main() {
    BOOL ver9 = D3DXCheckVersion(D3D_SDK_VERSION, D3DX_SDK_VERSION);
    ID3DXBuffer* buf = nullptr;
    HRESULT hr1 = D3DXCreateBuffer(64, &buf);
    if (buf) buf->Release();

    HANDLE hWslProc = nullptr;
    HRESULT hrWsl = WslLaunch(L"MicaLinux", L"uname -a", FALSE, nullptr, nullptr, nullptr, &hWslProc);
    if (hWslProc) CloseHandle(hWslProc);

    IUnknown* pFx = nullptr;
    HRESULT hrFx = CreateFX(CLSID_FXEQ, &pFx);
    if (pFx) pFx->Release();

    X3DAUDIO_HANDLE h3d{};
    HRESULT hr3d = X3DAudioInitialize(SPEAKER_STEREO, X3DAUDIO_SPEED_OF_SOUND, h3d);

    if (!ver9 || hr1 != S_OK || hrWsl != S_OK || hrFx != S_OK || hr3d != S_OK || h3d[0] != 0x3Du) {
        std::printf("M125 FAIL %d/%ld/%ld/%ld/%ld/%u\n",
            (int)ver9, (long)hr1, (long)hrWsl, (long)hrFx, (long)hr3d, (unsigned)h3d[0]);
        return 1;
    }
    std::printf("M125_214DLL_OK %d/%ld/%ld/%u\n", (int)ver9, (long)hrWsl, (long)hrFx, (unsigned)h3d[0]);
    return 0x125;
}
