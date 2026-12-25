// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Verification App (Milestone 118 LANDMARK)
// Imports genuine D3DCompiler_41.dll, DPNet.dll, ntdsbcli.dll & WMI.dll via
// official MinGW headers + import libraries. Zero MicaNT headers. Exits 0x118.
// ============================================================================
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <d3dcompiler.h>
#include <dplay8.h>
#include <ntdsbcli.h>
#include <evntrace.h>
#include <cstdio>

int main() {
    // 1. D3DCompiler_41.dll (183rd Known DLL)
    ID3DBlob* code = nullptr;
    ID3DBlob* err  = nullptr;
    HRESULT hr1 = D3DCompile("float4 main():SV_Target{return 1;}", 34, "m118.hlsl", nullptr, nullptr, "main", "ps_4_0", 0, 0, &code, &err);
    size_t dxbcSz = (hr1 == S_OK && code) ? code->GetBufferSize() : 0;
    if (code) code->Release();
    if (err)  err->Release();
    if (hr1 != S_OK || dxbcSz < 64) return 1;

    // 2. DPNet.dll (184th Known DLL — DirectPlay 8 COM + 0xFF28 Ring-0 Handle)
    void* dpRaw = nullptr;
    HRESULT hr2 = DirectPlay8Create(&CLSID_DirectPlay8Peer, &dpRaw, nullptr);
    if (hr2 != S_OK || !dpRaw) return 2;
    auto* dpUnk = static_cast<IUnknown*>(dpRaw);
    dpUnk->Release();

    // 3. ntdsbcli.dll (185th Known DLL — AD NTDS Backup + 0xFF29 Ring-0 HBC)
    HBC hbc = nullptr;
    HRESULT hr3 = DsBackupPrepareW(L"localhost", 0, 0, nullptr, nullptr, &hbc);
    if (hr3 != S_OK || !hbc) return 3;
    WCHAR* dbNames = nullptr;
    DWORD dbSz = 0;
    HRESULT hr3b = DsBackupGetDatabaseNamesW(hbc, &dbNames, &dbSz);
    if (dbNames) DsBackupFree(dbNames);
    HRESULT hr3c = DsBackupEnd(hbc);
    if (hr3b != S_OK || dbSz < 10 || hr3c != S_OK) return 4;

    // 4. WMI.dll (186th Known DLL — ETW/WMI Trace Session + 0xFF2A Ring-0 Handle)
    TRACEHANDLE hTr = 0;
    EVENT_TRACE_PROPERTIES props{};
    props.Wnode.BufferSize = sizeof(props);
    ULONG st4a = StartTraceW(&hTr, L"MicaM118Session", &props);
    ULONG st4b = (st4a == 0 && hTr != 0) ? ControlTraceW(hTr, L"MicaM118Session", &props, EVENT_TRACE_CONTROL_STOP) : 1;
    if (st4a != 0 || st4b != 0) return 5;

    std::printf("M118-UNMOD-OK dxbc=%zu db=%lu\n", dxbcSz, static_cast<unsigned long>(dbSz));
    std::fflush(stdout);
    return 0x118;
}
