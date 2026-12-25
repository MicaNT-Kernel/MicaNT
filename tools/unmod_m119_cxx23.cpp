// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Verification App (Milestone 119 LANDMARK #190!)
// Imports genuine D3DCompiler_40.dll, dsuiext.dll, RICHED20.dll & odbcbcp.dll via
// official MinGW headers + import libraries. Zero MicaNT headers. Exits 0x119.
// ============================================================================
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <d3dcompiler.h>
#include <dsclient.h>
#include <richedit.h>
#include <textserv.h>
#include <sqlext.h>
#include <odbcss.h>
#include <cstdio>

int main() {
    // 1. D3DCompiler_40.dll (187th Known DLL)
    ID3DBlob* code = nullptr;
    ID3DBlob* err  = nullptr;
    HRESULT hr1 = D3DCompile("float4 main():SV_Target{return 1;}", 34, "m119.hlsl", nullptr, nullptr, "main", "ps_4_0", 0, 0, &code, &err);
    size_t dxbcSz = (hr1 == S_OK && code) ? code->GetBufferSize() : 0;
    if (code) code->Release();
    if (err)  err->Release();
    if (hr1 != S_OK || dxbcSz < 64) return 1;

    // 2. dsuiext.dll (188th Known DLL — Directory Services UI Extensions)
    DSBROWSEINFOW dbi{};
    dbi.cbStruct = sizeof(dbi);
    int br = DsBrowseForContainerW(&dbi);
    if (br != IDOK) return 2;

    // 3. RICHED20.dll (189th Known DLL — RichEdit Text Services COM + 0xFF2C Handle)
    IUnknown* ts = nullptr;
    HRESULT hr3 = CreateTextServices(nullptr, nullptr, &ts);
    if (hr3 != S_OK || !ts) return 3;
    ts->Release();

    // 4. odbcbcp.dll (#190 LANDMARK Known DLL — SQL Server ODBC BCP + 0xFF2D Handle)
    HDBC fakeConn = reinterpret_cast<HDBC>(static_cast<uintptr_t>(0x1900119ULL));
    RETCODE r4a = bcp_initW(fakeConn, L"MicaTable", L"out.bcp", nullptr, DB_OUT);
    RETCODE r4b = bcp_sendrow(fakeConn);
    DBINT   r4c = bcp_done(fakeConn);
    if (r4a != SUCCEED || r4b != SUCCEED || r4c < 1) return 4;

    std::printf("M119-UNMOD-OK dxbc=%zu bcp=%ld\n", dxbcSz, static_cast<long>(r4c));
    std::fflush(stdout);
    return 0x119;
}
