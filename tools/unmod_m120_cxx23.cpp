// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Verification App (Milestone 120!)
// Imports genuine D3DCompiler_39.dll, icmp.dll, VSSAPI.DLL & IPROP.dll via
// official MinGW headers + import libraries. Zero MicaNT headers. Exits 0x120.
// ============================================================================
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <d3dcompiler.h>
#include <ipexport.h>
#include <icmpapi.h>
#include <vss.h>
#include <vsbackup.h>
#include <objbase.h>
#include <cstdio>

int main() {
    // 1. D3DCompiler_39.dll (191st Known DLL)
    ID3DBlob* sig = nullptr;
    const char dxbc[8] = { 'D','X','B','C',0,0,0,0 };
    HRESULT hr1 = D3DGetInputAndOutputSignatureBlob(dxbc, sizeof(dxbc), &sig);
    size_t sigSz = (hr1 == S_OK && sig) ? sig->GetBufferSize() : 0;
    if (sig) sig->Release();
    if (hr1 != S_OK || sigSz < 16) return 1;

    // 2. icmp.dll (192nd Known DLL — Classic WinNT ICMP Echo + 0xFF2E Handle)
    HANDLE hIcmp = IcmpCreateFile();
    if (!hIcmp || hIcmp == INVALID_HANDLE_VALUE) return 2;
    char sendData[8] = "Mica120";
    char repBuf[sizeof(ICMP_ECHO_REPLY) + 16]{};
    DWORD nRep = IcmpSendEcho(hIcmp, 0x0100007Fu, sendData, sizeof(sendData), nullptr, repBuf, sizeof(repBuf), 1000u);
    BOOL clIcmp = IcmpCloseHandle(hIcmp);
    if (nRep != 1u || !clIcmp) return 3;

    // 3. VSSAPI.DLL (193rd Known DLL — Volume Shadow Copy Service)
    BOOL snapped = FALSE;
    LONG cap = 0;
    HRESULT hr3 = IsVolumeSnapshotted(const_cast<VSS_PWSZ>(L"C:\\"), &snapped, &cap);
    if (hr3 != S_OK || !snapped) return 4;

    // 4. IPROP.dll (194th Known DLL — COM PropVariant / Structured Property Storage)
    PROPVARIANT pv1{}, pv2{};
    pv1.vt   = VT_UI4;
    pv1.ulVal = 0x120u;
    HRESULT hr4a = PropVariantCopy(&pv2, &pv1);
    HRESULT hr4b = PropVariantClear(&pv2);
    HRESULT hr4c = PropVariantClear(&pv1);
    if (hr4a != S_OK || hr4b != S_OK || hr4c != S_OK) return 5;

    std::printf("M120-UNMOD-OK sig=%zu icmp=%lu vss=%d\n", sigSz, static_cast<unsigned long>(nRep), static_cast<int>(snapped));
    std::fflush(stdout);
    return 0x120;
}
