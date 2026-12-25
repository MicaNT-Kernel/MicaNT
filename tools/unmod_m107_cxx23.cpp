// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m107_cxx23.cpp)
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <winsock2.h>, <windows.h>, <objbase.h>, <prsht.h>, <aclui.h>, <activeds.h>,
//   <clusapi.h>, <traffic.h>
// Links standard MinGW-w64 -laclui -lactiveds -lclusapi -ltraffic!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <prsht.h>
#include <aclui.h>
#include <activeds.h>
#pragma push_macro("_WIN32_WINNT")
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0502
#include <clusapi.h>
#pragma pop_macro("_WIN32_WINNT")
#include <traffic.h>
#include <cstdio>
#include <cwchar>

int main() {
    // 1. aclui.dll (139th)
    int dummySecInfo = 1;
    auto* psi = reinterpret_cast<LPSECURITYINFO>(&dummySecInfo);
    HPROPSHEETPAGE hPage = CreateSecurityPage(psi);
    BOOL ed1 = EditSecurity(nullptr, psi);
    bool aclOk = (hPage != nullptr && ed1 == TRUE && CloseHandle(reinterpret_cast<HANDLE>(hPage)) == TRUE);

    // 2. activeds.dll (#140 LANDMARK!)
    LPWSTR s = AllocADsStr(L"LDAP://DC=micant,DC=sovereign");
    BYTE raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    LPWSTR enc = nullptr;
    HRESULT e1 = ADsEncodeBinaryData(raw, 4u, &enc);
    ADsSetLastError(0x107u, L"MicaADsOk", L"LDAP");
    DWORD errOut = 0u;
    wchar_t errBuf[64]{}, provBuf[32]{};
    HRESULT e2 = ADsGetLastError(&errOut, errBuf, 64u, provBuf, 32u);
    IUnknown* pUnk = nullptr;
    HRESULT e3 = ADsGetObject(L"LDAP://rootDSE", IID_IUnknown, reinterpret_cast<void**>(&pUnk));
    bool adsOk = (s != nullptr && wcscmp(s, L"LDAP://DC=micant,DC=sovereign") == 0 &&
                  e1 == S_OK && enc != nullptr && wcscmp(enc, L"\\DE\\AD\\BE\\EF") == 0 &&
                  e2 == S_OK && errOut == 0x107u && wcscmp(provBuf, L"LDAP") == 0 &&
                  e3 == S_OK && pUnk != nullptr);
    if (pUnk) pUnk->Release();
    if (enc) FreeADsMem(enc);
    if (s) FreeADsStr(s);

    // 3. clusapi.dll (141st)
    DWORD cState = 0u;
    DWORD c1 = GetNodeClusterState(nullptr, &cState);
    HCLUSTER hClus = OpenCluster(nullptr);
    wchar_t cName[64]{}; DWORD cNameLen = 64u;
    CLUSTERVERSIONINFO cvi{}; cvi.dwVersionInfoSize = sizeof(cvi);
    DWORD c2 = hClus ? GetClusterInformation(hClus, cName, &cNameLen, &cvi) : ERROR_INVALID_HANDLE;
    HNODE hNode = hClus ? OpenClusterNode(hClus, L"MicaNode01") : nullptr;
    CLUSTER_NODE_STATE nSt = hNode ? GetClusterNodeState(hNode) : ClusterNodeStateUnknown;
    HGROUP hGrp = hClus ? OpenClusterGroup(hClus, L"Cluster Group") : nullptr;
    CLUSTER_GROUP_STATE gSt = hGrp ? GetClusterGroupState(hGrp, nullptr, nullptr) : ClusterGroupStateUnknown;
    HRESOURCE hRes = hClus ? OpenClusterResource(hClus, L"Cluster Name") : nullptr;
    CLUSTER_RESOURCE_STATE rSt = hRes ? GetClusterResourceState(hRes, nullptr, nullptr, nullptr, nullptr) : ClusterResourceStateUnknown;
    bool clusOk = (c1 == ERROR_SUCCESS && cState == ClusterStateRunning &&
                   hClus != nullptr && c2 == ERROR_SUCCESS && wcscmp(cName, L"MicaCluster01") == 0 &&
                   cvi.MajorVersion == 10u && cvi.BuildNumber == 26100u &&
                   hNode != nullptr && nSt == ClusterNodeUp &&
                   hGrp != nullptr && gSt == ClusterGroupOnline &&
                   hRes != nullptr && rSt == ClusterResourceOnline);
    if (hRes) CloseClusterResource(hRes);
    if (hGrp) CloseClusterGroup(hGrp);
    if (hNode) CloseClusterNode(hNode);
    if (hClus) CloseCluster(hClus);

    // 4. traffic.dll (142nd)
    HANDLE hClient = nullptr, hIfc = nullptr, hFlow = nullptr, hFilt = nullptr;
    TCI_CLIENT_FUNC_LIST fl{};
    ULONG t1 = TcRegisterClient(CURRENT_TCI_VERSION, nullptr, &fl, &hClient);
    TC_IFC_DESCRIPTOR desc{}; ULONG dsz = sizeof(desc);
    ULONG t2 = hClient ? TcEnumerateInterfaces(hClient, &dsz, &desc) : ERROR_INVALID_HANDLE;
    ULONG t3 = (t2 == NO_ERROR && desc.pInterfaceName) ? TcOpenInterfaceW(desc.pInterfaceName, hClient, nullptr, &hIfc) : ERROR_INVALID_HANDLE;
    TC_GEN_FLOW genFlow{};
    ULONG t4 = hIfc ? TcAddFlow(hIfc, nullptr, 0u, &genFlow, &hFlow) : ERROR_INVALID_HANDLE;
    TC_GEN_FILTER genFilt{};
    ULONG t5 = hFlow ? TcAddFilter(hFlow, &genFilt, &hFilt) : ERROR_INVALID_HANDLE;
    ULONG linkSpd = 0u, qsz = sizeof(linkSpd);
    ULONG t6 = hIfc ? TcQueryInterface(hIfc, nullptr, 0u, &qsz, &linkSpd) : ERROR_INVALID_HANDLE;
    bool tcOk = (t1 == NO_ERROR && hClient && t2 == NO_ERROR && desc.pInterfaceName &&
                 t3 == NO_ERROR && hIfc && t4 == NO_ERROR && hFlow &&
                 t5 == NO_ERROR && hFilt && t6 == NO_ERROR && linkSpd == 1000000000u);
    if (hFilt) TcDeleteFilter(hFilt);
    if (hFlow) TcDeleteFlow(hFlow);
    if (hIfc) TcCloseInterface(hIfc);
    if (hClient) TcDeregisterClient(hClient);

    if (aclOk && adsOk && clusOk && tcOk) {
        std::printf("M107_UNMOD_OK acl=1 ads=1 clus=%u tc=1\n", static_cast<unsigned>(cvi.BuildNumber));
        std::fflush(stdout);
        return 0x107;
    }
    std::printf("M107_UNMOD_FAIL acl=%d ads=%d clus=%d tc=%d\n", aclOk ? 1 : 0, adsOk ? 1 : 0, clusOk ? 1 : 0, tcOk ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
