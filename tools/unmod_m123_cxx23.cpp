// ============================================================================
// MicaNT Milestone 123 (206 Sovereign Known System32 DLLs):
//   Unmodified Retail C++23 4-DLL Verification Utility
//   Imports genuinely from: d3dx9_41.dll (203rd), computestorage.dll (204th),
//   winhvplatform.dll (205th), webauthn.dll (206th)
// ============================================================================

#include <windows.h>
#include <d3dx9.h>
#include <computestorage.h>
#include <winhvplatform.h>
#include <webauthn.h>
#include <cstdio>

int main() {
    BOOL ver9 = D3DXCheckVersion(D3D_SDK_VERSION, D3DX_SDK_VERSION);
    ID3DXBuffer* buf = nullptr;
    HRESULT hr1 = D3DXCreateBuffer(64, &buf);
    DWORD bsz = buf ? buf->GetBufferSize() : 0;
    if (buf) buf->Release();

    HRESULT hr2 = HcsInitializeWritableLayer(L"C:\\MicaLayer123", L"{}", nullptr);
    HRESULT hr3 = HcsDestroyLayer(L"C:\\MicaLayer123");

    WHV_PARTITION_HANDLE hPart = nullptr;
    HRESULT hr4 = WHvCreatePartition(&hPart);
    HRESULT hr5 = hPart ? WHvDeletePartition(hPart) : E_FAIL;

    DWORD waVer = WebAuthNGetApiVersionNumber();
    BOOL waAvail = FALSE;
    HRESULT hr6 = WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&waAvail);

    std::printf("M123 %d/%ld/%lu/%ld/%ld/%ld/%ld/%lu/%ld/%d\n",
        (int)ver9, (long)hr1, (unsigned long)bsz, (long)hr2, (long)hr3, (long)hr4, (long)hr5,
        (unsigned long)waVer, (long)hr6, (int)waAvail);
    if (!ver9 || hr1 != 0 || bsz != 64 || hr2 != 0 || hr3 != 0 || hr4 != 0 || hr5 != 0 || waVer < 4 || hr6 != 0 || !waAvail) return 1;
    return 0x123;
}
