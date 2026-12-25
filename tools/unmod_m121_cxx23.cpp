// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Verification App (Milestone 121 MEGA LANDMARK #600 WDK!)
// Imports genuine D3DCompiler_38.dll, d3dx9_43.dll, PSTOREC.DLL & MSFTEDIT.dll via
// official MinGW headers + import libraries. Zero MicaNT headers. Exits 0x121.
// ============================================================================
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <d3dcompiler.h>
#include <d3dx9.h>
#include <pstore.h>
#include <richedit.h>
#include <textserv.h>
#include <cstdio>

int main() {
    // 1. D3DCompiler_38.dll (195th Known DLL)
    ID3DBlob* sig = nullptr;
    const char dxbc[8] = { 'D','X','B','C',0,0,0,0 };
    HRESULT hr1 = D3DGetInputAndOutputSignatureBlob(dxbc, sizeof(dxbc), &sig);
    size_t sigSz = (hr1 == S_OK && sig) ? sig->GetBufferSize() : 0;
    if (sig) sig->Release();
    if (hr1 != S_OK || sigSz < 16) return 1;

    // 2. d3dx9_43.dll (196th Known DLL — Direct3D 9.0c Extensions + 0xFF31 Handle)
    BOOL okVer = D3DXCheckVersion(D3D_SDK_VERSION, D3DX_SDK_VERSION);
    ID3DXBuffer* buf = nullptr;
    HRESULT hr2 = D3DXCreateBuffer(64, &buf);
    DWORD bufSz = (hr2 == S_OK && buf) ? buf->GetBufferSize() : 0;
    if (buf) buf->Release();
    if (!okVer || hr2 != S_OK || bufSz != 64u) return 2;

    // 3. PSTOREC.DLL (197th Known DLL — Protected Storage Client + 0xFF32 Handle)
    IPStore* ps = nullptr;
    HRESULT hr3 = PStoreCreateInstance(&ps, nullptr, nullptr, 0);
    if (hr3 != S_OK || !ps) return 3;
    ps->Release();

    // 4. MSFTEDIT.dll (198th Known DLL — RichEdit 4.1+ Text Services + 0xFF33 Handle)
    IUnknown* ts = nullptr;
    HRESULT hr4 = CreateTextServices(nullptr, nullptr, &ts);
    if (hr4 != S_OK || !ts) return 4;
    ts->Release();

    std::printf("M121-UNMOD-OK sig=%zu d3dx9=%lu\n", sigSz, static_cast<unsigned long>(bufSz));
    std::fflush(stdout);
    return 0x121;
}
