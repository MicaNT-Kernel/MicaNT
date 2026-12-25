// ============================================================================
// MicaNT: Milestone 114 LANDMARK 170 Known DLLs Unmodified Retail C++23 Utility
// Links directly against official MinGW-w64 import libraries:
//   -lxaudio2_8 -ld3dcompiler_43 -lxinput1_3 -lsspicli -luuid
// Exercises XAudio2 2.8, D3DCompiler 43, XInput 1.3 & SSPI Client (#170!)
// Zero MicaNT-specific headers! Exits with 0x00000114.
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <windows.h>
#include <xaudio2.h>
#include <d3dcompiler.h>
#include <xinput.h>
#include <sspi.h>
#include <cstdio>
#include <cstring>

int main() {
    IXAudio2* xa = nullptr;
    HRESULT h1 = XAudio2Create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    if (FAILED(h1) || !xa) return 1;
    HRESULT h1b = xa->StartEngine();
    xa->StopEngine();
    xa->Release();
    if (FAILED(h1b)) return 2;

    ID3DBlob* blob = nullptr;
    HRESULT h2 = D3DCreateBlob(64, &blob);
    if (FAILED(h2) || !blob) return 3;
    SIZE_T bsz = blob->GetBufferSize();
    blob->Release();
    if (bsz != 64u) return 4;

    XINPUT_STATE xs{};
    DWORD x3 = XInputGetState(0, &xs);
    if (x3 != ERROR_SUCCESS || xs.dwPacketNumber == 0u) return 5;

    ULONG nPkg = 0;
    PSecPkgInfoW pInfo = nullptr;
    SECURITY_STATUS st = EnumerateSecurityPackagesW(&nPkg, &pInfo);
    if (st != SEC_E_OK || nPkg < 2u || !pInfo) return 6;
    FreeContextBuffer(pInfo);

    CredHandle cred{};
    TimeStamp exp{};
    st = AcquireCredentialsHandleW(nullptr, const_cast<SEC_WCHAR*>(L"Negotiate"), SECPKG_CRED_OUTBOUND,
                                   nullptr, nullptr, nullptr, nullptr, &cred, &exp);
    if (st != SEC_E_OK) return 7;
    FreeCredentialsHandle(&cred);

    std::printf("M114-170DLLs OK xa=1 d3dc=%u xi3=%lu sspi=%lu\n",
                static_cast<unsigned>(bsz), static_cast<unsigned long>(xs.dwPacketNumber),
                static_cast<unsigned long>(nPkg));
    std::fflush(stdout);
    return 0x114;
}
