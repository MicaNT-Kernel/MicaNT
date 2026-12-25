// ============================================================================
// MicaNT: Milestone 116 Unmodified Retail C++23 4-DLL Application
// Official Retail Headers ONLY: <windows.h>, <dxfile.h>, <wincrypt.h>,
//   <d3dcompiler.h>, <xinput.h>, <cstdio>
// Links: -ld3dxof -lcryptsp -ld3dcompiler_46 -lxinput1_2 -lole32 -luuid
// Verifies genuine PE32+ dynamic imports against:
//   d3dxof.dll (175th), cryptsp.dll (176th),
//   d3dcompiler_46.dll (177th), xinput1_2.dll (178th)
// Exits with 0x00000116 on full success.
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dxfile.h>
#include <wincrypt.h>
#include <d3dcompiler.h>
#include <xinput.h>
#include <cstdio>

int main() {
    // 1. d3dxof.dll (175th): DirectXFileCreate -> RegisterTemplates -> Release
    IDirectXFile* dxf = nullptr;
    HRESULT hr1 = DirectXFileCreate(&dxf);
    if (FAILED(hr1) || !dxf) return 0x11;
    char tpl[16] = "xof 0303txt 003";
    HRESULT hrTpl = dxf->RegisterTemplates(tpl, 15);
    ULONG rem1 = dxf->Release();
    if (FAILED(hrTpl) || rem1 != 0u) return 0x12;

    // 2. cryptsp.dll (176th): CryptAcquireContextW + GenRandom + Hash Lifecycle
    HCRYPTPROV hProv = 0;
    if (!CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) || !hProv) return 0x21;
    BYTE rnd[16]{};
    if (!CryptGenRandom(hProv, sizeof(rnd), rnd)) { CryptReleaseContext(hProv, 0); return 0x22; }
    HCRYPTHASH hHash = 0;
    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash) || !hHash) { CryptReleaseContext(hProv, 0); return 0x23; }
    const BYTE msg[4] = { 'M', '1', '1', '6' };
    BOOL h1 = CryptHashData(hHash, msg, sizeof(msg), 0);
    DWORD hSz = 4, hVal = 0;
    BOOL h2 = CryptGetHashParam(hHash, HP_HASHSIZE, reinterpret_cast<BYTE*>(&hVal), &hSz, 0);
    BOOL h3 = CryptDestroyHash(hHash);
    BOOL h4 = CryptReleaseContext(hProv, 0);
    if (!h1 || !h2 || hVal != 32u || !h3 || !h4) return 0x24;

    // 3. d3dcompiler_46.dll (177th): D3DCreateBlob + D3DCompile DXBC
    ID3DBlob* blob = nullptr;
    HRESULT hr2 = D3DCreateBlob(64, &blob);
    if (FAILED(hr2) || !blob || blob->GetBufferSize() != 64u) return 0x31;
    blob->Release();

    ID3DBlob* code = nullptr;
    HRESULT hr3 = D3DCompile("float4 m():SV_Target{return 1;}", 31, "m116.hlsl", nullptr, nullptr, "m", "ps_5_0", 0, 0, &code, nullptr);
    if (FAILED(hr3) || !code) return 0x32;
    const auto* ptr = static_cast<const unsigned char*>(code->GetBufferPointer());
    bool dxbc = (ptr && code->GetBufferSize() >= 64u && ptr[0] == 'D' && ptr[1] == 'X' && ptr[2] == 'B' && ptr[3] == 'C');
    code->Release();
    if (!dxbc) return 0x33;

    // 4. xinput1_2.dll (178th): XInputEnable + XInputGetState + XInputGetCapabilities
    XInputEnable(TRUE);
    XINPUT_STATE st{};
    XINPUT_CAPABILITIES caps{};
    if (XInputGetState(0, &st) != ERROR_SUCCESS) return 0x41;
    if (XInputGetCapabilities(0, 0, &caps) != ERROR_SUCCESS) return 0x42;

    std::printf("M116_OK dxof=1 csp=%lu d3dc46=1 xi2=%lu\n",
                static_cast<unsigned long>(hVal), static_cast<unsigned long>(st.dwPacketNumber));
    std::fflush(stdout);
    return 0x00000116;
}
