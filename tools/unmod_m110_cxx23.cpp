// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m110_cxx23.cpp)
// LANDMARK 512 WDK (2^9!) & 154 Sovereign Known System32 DLLs:
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <windows.h>, <mfapi.h>, <mfidl.h>, <npapi.h>, <sti.h>
// Links standard MinGW-w64 -lmf -lntlanman -lsti -lsamlib -luuid!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
extern "C" {
#include <npapi.h>
}
#include <sti.h>
#include <cstdio>
#include <cstring>
#include <cwchar>

// Windows SDK omits a public samlib.h; declare standard samlib.dll imports linked via -lsamlib
extern "C" {
__declspec(dllimport) LONG WINAPI SamConnect(void* serverName, HANDLE* serverHandle, DWORD desiredAccess, void* objAttrs);
__declspec(dllimport) LONG WINAPI SamOpenDomain(HANDLE serverHandle, DWORD desiredAccess, void* domainId, HANDLE* domainHandle);
__declspec(dllimport) LONG WINAPI SamOpenUser(HANDLE domainHandle, DWORD desiredAccess, DWORD userId, HANDLE* userHandle);
__declspec(dllimport) LONG WINAPI SamGetCompatibilityMode(HANDLE objectHandle, DWORD* mode);
__declspec(dllimport) LONG WINAPI SamEnumerateDomainsInSamServer(HANDLE serverHandle, DWORD* enumCtx, void** buffer, DWORD prefMaxLen, DWORD* countReturned);
__declspec(dllimport) LONG WINAPI SamFreeMemory(void* buffer);
__declspec(dllimport) LONG WINAPI SamCloseHandle(HANDLE samHandle);
}

int main() {
    // 1. mf.dll (151st)
    IMFMediaSession* pSess = nullptr;
    IMFTopology* pTopo = nullptr;
    IMFTopologyNode* pNode = nullptr;
    IMFSourceResolver* pRes = nullptr;
    HRESULT m1 = MFCreateMediaSession(nullptr, &pSess);
    HRESULT m2 = MFCreateTopology(&pTopo);
    HRESULT m3 = MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &pNode);
    HRESULT m4 = MFCreateSourceResolver(&pRes);
    bool mfOk = (m1 == S_OK && pSess && m2 == S_OK && pTopo && m3 == S_OK && pNode && m4 == S_OK && pRes);
    if (pRes) pRes->Release();
    if (pNode) pNode->Release();
    if (pTopo) pTopo->Release();
    if (pSess) pSess->Release();

    // 2. ntlanman.dll (152nd)
    DWORD specVer = NPGetCaps(WNNC_SPEC_VERSION);
    DWORD netType = NPGetCaps(WNNC_NET_TYPE);
    wchar_t userBuf[64]{};
    DWORD uLen = 64u;
    DWORD l1 = NPGetUser(nullptr, userBuf, &uLen);
    HANDLE hEnum = nullptr;
    DWORD l2 = NPOpenEnum(RESOURCE_CONNECTED, RESOURCETYPE_ANY, 0u, nullptr, &hEnum);
    DWORD cnt = 1u, bufSz = 0u;
    DWORD l3 = hEnum ? NPEnumResource(hEnum, &cnt, nullptr, &bufSz) : 1u;
    DWORD l4 = hEnum ? NPCloseEnum(hEnum) : 1u;
    bool lanOk = (specVer == WNNC_SPEC_VERSION51 && netType == WNNC_NET_LANMAN &&
                  l1 == WN_SUCCESS && wcsncmp(userBuf, L"MICANT\\", 7) == 0 &&
                  l2 == WN_SUCCESS && hEnum && l3 == WN_NO_MORE_ENTRIES && l4 == WN_SUCCESS);

    // 3. sti.dll (153rd)
    IStillImageW* pSti = nullptr;
    HRESULT s1 = StiCreateInstanceW(GetModuleHandleW(nullptr), STI_VERSION, &pSti, nullptr);
    IUnknown* pUnk = nullptr;
    HRESULT s2 = pSti ? pSti->QueryInterface(IID_IUnknown, reinterpret_cast<void**>(&pUnk)) : E_FAIL;
    bool stiOk = (s1 == S_OK && pSti != nullptr && s2 == S_OK && pUnk != nullptr);
    if (pUnk) pUnk->Release();
    if (pSti) pSti->Release();

    // 4. samlib.dll (154th)
    HANDLE hSrv = nullptr, hDom = nullptr, hUsr = nullptr;
    LONG a1 = SamConnect(nullptr, &hSrv, 0x000F003Fu, nullptr);
    LONG a2 = hSrv ? SamOpenDomain(hSrv, 0x000F07FFu, nullptr, &hDom) : -1;
    LONG a3 = hDom ? SamOpenUser(hDom, 0x000F07FFu, 500u, &hUsr) : -1;
    DWORD compat = 0u;
    LONG a4 = hDom ? SamGetCompatibilityMode(hDom, &compat) : -1;
    DWORD enumCtx = 0u, domCnt = 0u;
    void* domBuf = nullptr;
    LONG a5 = hSrv ? SamEnumerateDomainsInSamServer(hSrv, &enumCtx, &domBuf, 4096u, &domCnt) : -1;
    if (domBuf) SamFreeMemory(domBuf);
    LONG c1 = hUsr ? SamCloseHandle(hUsr) : -1;
    LONG c2 = hDom ? SamCloseHandle(hDom) : -1;
    LONG c3 = hSrv ? SamCloseHandle(hSrv) : -1;
    bool samOk = (a1 == 0 && hSrv && a2 == 0 && hDom && a3 == 0 && hUsr &&
                  a4 == 0 && compat == 2u && a5 == 0 && domCnt == 1u &&
                  c1 == 0 && c2 == 0 && c3 == 0);

    if (mfOk && lanOk && stiOk && samOk) {
        std::printf("M110_UNMOD_OK mf=1 lan=1 sti=1 sam=%lu\n", static_cast<unsigned long>(compat));
        std::fflush(stdout);
        return 0x110;
    }
    std::printf("M110_UNMOD_FAIL mf=%d lan=%d sti=%d sam=%d\n", mfOk ? 1 : 0, lanOk ? 1 : 0, stiOk ? 1 : 0, samOk ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
