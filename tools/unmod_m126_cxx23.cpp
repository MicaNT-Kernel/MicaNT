// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility for Milestone 126 (218 DLLs!)
// Links against REAL upstream llvm-mingw import libraries:
//   -ld3dx9_38 -lmfplay -lbcryptprimitives -lxinputuap -luuid
// Exercises ALL 4 new Sovereign Known System32 DLLs (215th..218th)!
// -Wall -Wextra -Werror clean.
// ============================================================================

#include <windows.h>
#include <d3dx9.h>
#include <mfplay.h>
#include <bcrypt.h>
#include <xinput.h>
#include <cstdio>

extern "C" BOOL WINAPI ProcessPrng(PBYTE pbData, SIZE_T cbData);

int main() {
    BOOL ver9 = D3DXCheckVersion(D3D_SDK_VERSION, D3DX_SDK_VERSION);
    ID3DXBuffer* buf = nullptr;
    HRESULT hr1 = D3DXCreateBuffer(64, &buf);
    if (buf) buf->Release();

    IMFPMediaPlayer* pPlayer = nullptr;
    HRESULT hrMfp = MFPCreateMediaPlayer(nullptr, FALSE, 0, nullptr, nullptr, &pPlayer);
    MFP_MEDIAPLAYER_STATE stMfp = MFP_MEDIAPLAYER_STATE_EMPTY;
    if (pPlayer) {
        pPlayer->Play();
        pPlayer->GetState(&stMfp);
        pPlayer->Shutdown();
        pPlayer->Release();
    }

    BYTE rnd[16]{};
    BOOL prngOk = ProcessPrng(rnd, sizeof(rnd));
    unsigned rndMix = 0u;
    for (BYTE b : rnd) rndMix |= b;

    XINPUT_STATE xi{};
    DWORD xiSt = XInputGetState(0, &xi);

    if (!ver9 || hr1 != S_OK || hrMfp != S_OK || stMfp != MFP_MEDIAPLAYER_STATE_PLAYING ||
        !prngOk || rndMix == 0u || xiSt != ERROR_SUCCESS || xi.dwPacketNumber == 0u) {
        std::printf("M126 FAIL %d/%ld/%ld/%d/%d/%u/%lu\n",
            (int)ver9, (long)hr1, (long)hrMfp, (int)stMfp, (int)prngOk, rndMix, (unsigned long)xiSt);
        return 1;
    }
    std::printf("M126_218DLL_OK %d/%d/%u/%lu\n", (int)ver9, (int)stMfp, rndMix, (unsigned long)xi.dwPacketNumber);
    return 0x126;
}
