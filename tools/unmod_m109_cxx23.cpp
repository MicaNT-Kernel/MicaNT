// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m109_cxx23.cpp)
// DOUBLE LANDMARK: 150 Sovereign Known System32 DLLs & 504 WDK (500+!)
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <winsock2.h>, <windows.h>, <wdsclientapi.h>, <mfapi.h>, <mfidl.h>,
//   <evr.h>, <p2p.h>, <sspi.h>, <schannel.h>
// Links standard MinGW-w64 -lwdsclientapi -levr -lp2p -lschannel -luuid!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wdsclientapi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <evr.h>
#include <p2p.h>
#include <sspi.h>
extern "C" {
#include <schannel.h>
}
#include <cstdio>
#include <cstring>
#include <cwchar>

int main() {
    // 1. wdsclientapi.dll (147th)
    wchar_t srv[] = L"wds.micant.local";
    HANDLE hSess = nullptr, hFind = nullptr;
    HRESULT d1 = WdsCliCreateSession(srv, nullptr, &hSess);
    HRESULT d2 = hSess ? WdsCliAuthorizeSession(hSess, nullptr) : E_FAIL;
    HRESULT d3 = hSess ? WdsCliFindFirstImage(hSess, &hFind) : E_FAIL;
    PWSTR imgName = nullptr;
    DWORD arch = 0u;
    HRESULT d4 = hFind ? WdsCliGetImageName(hFind, &imgName) : E_FAIL;
    HRESULT d5 = hFind ? WdsCliGetImageArchitecture(hFind, &arch) : E_FAIL;
    bool wdsOk = (d1 == S_OK && hSess && d2 == S_OK && d3 == S_OK && hFind &&
                  d4 == S_OK && imgName && wcsncmp(imgName, L"MicaNT", 6) == 0 &&
                  d5 == S_OK && arch == PROCESSOR_ARCHITECTURE_AMD64);
    if (hFind) WdsCliClose(hFind);
    if (hSess) WdsCliClose(hSess);

    // 2. evr.dll (148th)
    IUnknown* pPres = nullptr;
    IUnknown* pMix  = nullptr;
    HRESULT e1 = MFCreateVideoMixerAndPresenter(nullptr, nullptr, IID_IUnknown, reinterpret_cast<void**>(&pMix),
                                                IID_IUnknown, reinterpret_cast<void**>(&pPres));
    BYTE srcImg[16] = { 1,2,3,4, 0,0,0,0, 5,6,7,8, 0,0,0,0 };
    BYTE dstImg[16]{};
    HRESULT e2 = MFCopyImage(dstImg, 8, srcImg, 8, 4u, 2u);
    bool evrOk = (e1 == S_OK && pMix && pPres && e2 == S_OK &&
                  dstImg[0] == 1 && dstImg[3] == 4 && dstImg[8] == 5 && dstImg[11] == 8);
    if (pPres) pPres->Release();
    if (pMix) pMix->Release();

    // 3. p2p.dll (149th)
    PEER_VERSION_DATA pv{};
    HRESULT p1 = PeerGroupStartup(PEER_GROUP_VERSION, &pv);
    HGROUP hGrp = nullptr;
    HRESULT p2 = PeerGroupCreate(nullptr, &hGrp);
    DWORD gStatus = 0u;
    HRESULT p3 = hGrp ? PeerGroupGetStatus(hGrp, &gStatus) : E_FAIL;
    HRESULT p4 = hGrp ? PeerGroupClose(hGrp) : E_FAIL;
    HRESULT p5 = PeerGroupShutdown();
    bool p2pOk = (p1 == S_OK && pv.wHighestVersion >= 1u && p2 == S_OK && hGrp &&
                  p3 == S_OK && (gStatus & 3u) == 3u && p4 == S_OK && p5 == S_OK);

    // 4. schannel.dll (#150 LANDMARK!)
    BOOL s1 = SslEmptyCacheW(nullptr, 0u);
    DWORD maxBits = SslGetMaximumKeySize(0u);
    BYTE rnd[16]{};
    SslGenerateRandomBits(rnd, 16);
    bool nonZero = false;
    for (int i = 0; i < 16; ++i) if (rnd[i] != 0) nonZero = true;
    BYTE dummyDer[8] = { 0x30, 0x82, 0x01, 0x50, 0x00, 0x00, 0x00, 0x00 };
    PX509Certificate pCert = nullptr;
    BOOL s2 = SslCrackCertificate(dummyDer, sizeof(dummyDer), 0u, &pCert);
    bool schOk = (s1 == TRUE && maxBits == 4096u && nonZero && s2 == TRUE &&
                  pCert != nullptr && pCert->Version == 3u && pCert->pszSubject != nullptr);
    if (pCert) SslFreeCertificate(pCert);

    if (wdsOk && evrOk && p2pOk && schOk) {
        std::printf("M109_UNMOD_OK wds=1 evr=1 p2p=1 sch=%lu\n", static_cast<unsigned long>(maxBits));
        std::fflush(stdout);
        return 0x109;
    }
    std::printf("M109_UNMOD_FAIL wds=%d evr=%d p2p=%d sch=%d\n", wdsOk ? 1 : 0, evrOk ? 1 : 0, p2pOk ? 1 : 0, schOk ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
