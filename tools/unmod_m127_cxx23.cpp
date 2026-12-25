// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility for Milestone 127 LANDMARK (#222 DLLs!)
// Links against REAL upstream llvm-mingw import libraries:
//   -ld3dx11_43 -ldirectml -ld3dx10_43 -lcryptbase -luuid
// Exercises ALL 4 new Sovereign Known System32 DLLs (219th..222nd, #220 directml.dll!):
//   d3dx11_43.dll, directml.dll, d3dx10_43.dll, cryptbase.dll
// -Wall -Wextra -Werror clean.
// ============================================================================

#include <windows.h>
#include <cstdio>

extern "C" {
BOOL WINAPI D3DX11CheckVersion(UINT d3dSdkVer, UINT d3dx11SdkVer);
HRESULT WINAPI D3DX11CreateThreadPump(UINT cIoThreads, UINT cProcThreads, void** ppThreadPump);
HRESULT WINAPI DMLCreateDevice(IUnknown* d3d12Device, UINT flags, REFIID riid, void** ppv);
BOOL WINAPI D3DX10CheckVersion(UINT d3dSdkVer, UINT d3dx10SdkVer);
HRESULT WINAPI D3DX10CreateThreadPump(UINT cIoThreads, UINT cProcThreads, void** ppThreadPump);
BOOLEAN WINAPI SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength);
LONG WINAPI SystemFunction040(PVOID Memory, ULONG MemorySize, ULONG OptionFlags);
LONG WINAPI SystemFunction041(PVOID Memory, ULONG MemorySize, ULONG OptionFlags);
}

static const GUID kIidDmlDevice = {0x6dbd6437u, 0x96fdu, 0x423fu, {0xa9,0x8c,0xae,0x5e,0x7c,0x2a,0x57,0x3f}};

int main() {
    BOOL v11 = D3DX11CheckVersion(7, 43);
    IUnknown* pPump11 = nullptr;
    HRESULT hr11 = D3DX11CreateThreadPump(1, 1, reinterpret_cast<void**>(&pPump11));
    if (pPump11) pPump11->Release();

    IUnknown* pDml = nullptr;
    HRESULT hrDml = DMLCreateDevice(nullptr, 0, kIidDmlDevice, reinterpret_cast<void**>(&pDml));
    if (pDml) pDml->Release();

    BOOL v10 = D3DX10CheckVersion(29, 43);
    IUnknown* pPump10 = nullptr;
    HRESULT hr10 = D3DX10CreateThreadPump(1, 1, reinterpret_cast<void**>(&pPump10));
    if (pPump10) pPump10->Release();

    BYTE rnd[16]{};
    BOOLEAN okR = SystemFunction036(rnd, sizeof(rnd));
    unsigned rndMix = 0u;
    for (BYTE b : rnd) rndMix |= b;

    BYTE secret[16] = {'M','i','c','a','N','T','_','M','1','2','7','_','2','2','2','!'};
    LONG stEnc = SystemFunction040(secret, sizeof(secret), 0u);
    bool changed = (secret[0] != 'M' || secret[1] != 'i');
    LONG stDec = SystemFunction041(secret, sizeof(secret), 0u);
    bool restored = (secret[0] == 'M' && secret[11] == '_' && secret[15] == '!');

    if (!v11 || hr11 != S_OK || hrDml != S_OK || !v10 || hr10 != S_OK ||
        !okR || rndMix == 0u || stEnc != 0 || stDec != 0 || !changed || !restored) {
        std::printf("M127 FAIL %d/%ld/%ld/%d/%ld/%d/%u/%ld/%ld\n",
            (int)v11, (long)hr11, (long)hrDml, (int)v10, (long)hr10, (int)okR, rndMix, (long)stEnc, (long)stDec);
        return 1;
    }
    std::printf("M127_222DLL_LANDMARK_OK %d/%d/%u\n", (int)v11, (int)v10, rndMix);
    return 0x127;
}
