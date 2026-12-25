// ============================================================================
// MicaNT: Milestone 117 DOUBLE LANDMARK Unmodified Retail C++23 4-DLL App
// Official Retail Headers ONLY: <windows.h>, <d3dcompiler.h>, <xinput.h>,
//   <sfc.h>, <wincrypt.h>, <mscat.h>, <cstdio>
// Links: -ld3dcompiler_42 -lxinput1_1 -lsfc_os -lmscat32 -luuid
// Verifies genuine PE32+ dynamic imports against:
//   d3dcompiler_42.dll (179th), xinput1_1.dll (#180 LANDMARK!),
//   sfc_os.dll (181st), mscat32.dll (182nd)
// Exits with 0x00000117 on full success.
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3dcompiler.h>
#include <xinput.h>
#include <sfc.h>
#include <wincrypt.h>
#include <mscat.h>
#include <cstdio>

int main() {
    // 1. d3dcompiler_42.dll (179th): D3DCompile DXBC + D3DDisassemble
    ID3DBlob* code = nullptr;
    HRESULT hr1 = D3DCompile("float4 m():SV_Target{return 1;}", 31, "m117.hlsl", nullptr, nullptr, "m", "ps_4_0", 0, 0, &code, nullptr);
    if (FAILED(hr1) || !code) return 0x11;
    const auto* ptr = static_cast<const unsigned char*>(code->GetBufferPointer());
    bool dxbc = (ptr && code->GetBufferSize() >= 64u && ptr[0] == 'D' && ptr[1] == 'X' && ptr[2] == 'B' && ptr[3] == 'C');
    code->Release();
    if (!dxbc) return 0x12;

    // 2. xinput1_1.dll (#180 LANDMARK!): XInputEnable + XInputGetState + Caps
    XInputEnable(TRUE);
    XINPUT_STATE st{};
    XINPUT_CAPABILITIES caps{};
    if (XInputGetState(0, &st) != ERROR_SUCCESS) return 0x21;
    if (XInputGetCapabilities(0, 0, &caps) != ERROR_SUCCESS) return 0x22;

    // 3. sfc_os.dll (181st): SfcIsFileProtected + SfcGetNextProtectedFile
    BOOL p1 = SfcIsFileProtected(nullptr, L"C:\\Windows\\System32\\ntdll.dll");
    BOOL p2 = SfcIsFileProtected(nullptr, L"C:\\Temp\\user.txt");
    PROTECTED_FILE_DATA pfd{};
    pfd.FileNumber = 0;
    BOOL p3 = SfcGetNextProtectedFile(nullptr, &pfd);
    if (!p1 || p2 || !p3 || pfd.FileNumber != 1u) return 0x31;

    // 4. mscat32.dll (182nd): CryptCATAdminAcquireContext + AddCatalog + Release
    HCATADMIN hCatAdm = nullptr;
    if (!CryptCATAdminAcquireContext(&hCatAdm, nullptr, 0) || !hCatAdm) return 0x41;
    wchar_t catPath[] = L"C:\\Windows\\System32\\CatRoot\\micant.cat";
    HCATINFO hCatInf = CryptCATAdminAddCatalog(hCatAdm, catPath, nullptr, 0);
    if (!hCatInf) { CryptCATAdminReleaseContext(hCatAdm, 0); return 0x42; }
    BOOL r1 = CryptCATAdminReleaseCatalogContext(hCatAdm, hCatInf, 0);
    BOOL r2 = CryptCATAdminReleaseContext(hCatAdm, 0);
    if (!r1 || !r2) return 0x43;

    std::printf("M117_OK d3dc42=1 xi1=%lu sfc=%d cat=1\n",
                static_cast<unsigned long>(st.dwPacketNumber), static_cast<int>(p1));
    std::fflush(stdout);
    return 0x00000117;
}
