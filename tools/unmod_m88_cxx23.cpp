// ============================================================================
// unmod_m88_cxx23.cpp — Unmodified Retail C++23 4-DLL Utility (Milestone 88)
// ZERO MicaNT headers! Pure standard Win32 SDK + ISO C++23:
//   <winsock2.h> + <mswsock.h> (mswsock.dll 63rd)
//   <dhcpcsdk.h>               (dhcpcsvc.dll 64th)
//   <wlanapi.h>                (wlanapi.dll 65th)
//   <bluetoothapis.h>          (bluetoothapis.dll 66th)
// Compiled with standard llvm-mingw clang++ -std=c++23 -O2
// -lmswsock -ldhcpcsvc -lwlanapi -lbluetoothapis -lws2_32
// Exits with 0x88 on full verification!
// ============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <mswsock.h>
#include <windows.h>
#include <dhcpcsdk.h>
#include <wlanapi.h>
#include <bluetoothapis.h>

#include <cstdio>
#include <cstring>
#include <string>

int main() {
    // 1. mswsock.dll (63rd Known DLL): AcceptEx + GetAcceptExSockaddrs + TransmitFile
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    SOCKET sListen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET sAccept = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sListen == INVALID_SOCKET || sAccept == INVALID_SOCKET) return 2;

    sockaddr_in bindAddr{};
    bindAddr.sin_family      = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port        = htons(18888);
    (void)bind(sListen, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr));
    (void)listen(sListen, 4);

    char accBuf[128]{};
    DWORD accBytes = 0;
    OVERLAPPED ov{};
    BOOL accOk = AcceptEx(sListen, sAccept, accBuf, 0, sizeof(sockaddr_in) + 16, sizeof(sockaddr_in) + 16, &accBytes, &ov);
    sockaddr* pLocal = nullptr;
    sockaddr* pRemote = nullptr;
    int localLen = 0, remoteLen = 0;
    GetAcceptExSockaddrs(accBuf, 0, sizeof(sockaddr_in) + 16, sizeof(sockaddr_in) + 16, &pLocal, &localLen, &pRemote, &remoteLen);

    const char hdr[] = "M88-HDR";
    const char trl[] = "M88-TRL";
    TRANSMIT_FILE_BUFFERS tfb{};
    tfb.Head       = const_cast<char*>(hdr);
    tfb.HeadLength = sizeof(hdr) - 1;
    tfb.Tail       = const_cast<char*>(trl);
    tfb.TailLength = sizeof(trl) - 1;
    BOOL tfOk = TransmitFile(sAccept, nullptr, 0, 0, nullptr, &tfb, 0);
    closesocket(sAccept);
    closesocket(sListen);
    WSACleanup();
    if (!accOk || !pLocal || !pRemote || localLen < 16 || remoteLen < 16 || !tfOk) return 3;

    // 2. dhcpcsvc.dll (64th Known DLL): DhcpCApiInitialize + DhcpRequestParams + DhcpCApiCleanup
    DWORD dhcpVer = 0;
    if (DhcpCApiInitialize(&dhcpVer) != ERROR_SUCCESS || dhcpVer < 2) return 4;
    DHCPCAPI_PARAMS recParams[2]{};
    recParams[0].OptionId = OPTION_ROUTER_ADDRESS; // 3
    recParams[1].OptionId = OPTION_DOMAIN_NAME;    // 15
    DHCPCAPI_PARAMS_ARRAY sendArr{ 0, nullptr };
    DHCPCAPI_PARAMS_ARRAY recArr{ 2, recParams };
    BYTE dhcpBuf[128]{};
    DWORD dhcpSz = sizeof(dhcpBuf);
    wchar_t adapterW[] = L"e1000e0";
    DWORD dRc = DhcpRequestParams(DHCPCAPI_REQUEST_SYNCHRONOUS, nullptr, adapterW, nullptr, sendArr, recArr, dhcpBuf, &dhcpSz, nullptr);
    DhcpCApiCleanup();
    if (dRc != ERROR_SUCCESS || recParams[0].nBytesData != 4 || recParams[1].nBytesData < 6) return 5;
    std::string dom(reinterpret_cast<const char*>(recParams[1].Data), recParams[1].nBytesData);
    if (dom != "micant.local") return 6;

    // 3. wlanapi.dll (65th Known DLL): WlanOpenHandle + WlanEnumInterfaces + WlanGetAvailableNetworkList + WlanFreeMemory + WlanCloseHandle
    DWORD negVer = 0;
    HANDLE hWlan = nullptr;
    if (WlanOpenHandle(2, nullptr, &negVer, &hWlan) != ERROR_SUCCESS || negVer != 2 || !hWlan) return 7;
    PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
    if (WlanEnumInterfaces(hWlan, nullptr, &pIfList) != ERROR_SUCCESS || !pIfList || pIfList->dwNumberOfItems < 1) return 8;
    GUID ifGuid = pIfList->InterfaceInfo[0].InterfaceGuid;
    PWLAN_AVAILABLE_NETWORK_LIST pNetList = nullptr;
    if (WlanGetAvailableNetworkList(hWlan, &ifGuid, 0, nullptr, &pNetList) != ERROR_SUCCESS || !pNetList || pNetList->dwNumberOfItems < 2) {
        WlanFreeMemory(pIfList);
        WlanCloseHandle(hWlan, nullptr);
        return 9;
    }
    DWORD sig0 = pNetList->Network[0].wlanSignalQuality;
    WlanFreeMemory(pNetList);
    WlanFreeMemory(pIfList);
    if (WlanCloseHandle(hWlan, nullptr) != ERROR_SUCCESS || sig0 < 90) return 10;

    // 4. bluetoothapis.dll (66th Known DLL): BluetoothFindFirstRadio + BluetoothGetRadioInfo + BluetoothFindFirstDevice + Close
    BLUETOOTH_FIND_RADIO_PARAMS frp{ sizeof(BLUETOOTH_FIND_RADIO_PARAMS) };
    HANDLE hRadio = nullptr;
    HBLUETOOTH_RADIO_FIND hRadFind = BluetoothFindFirstRadio(&frp, &hRadio);
    if (!hRadFind || !hRadio) return 11;
    BLUETOOTH_RADIO_INFO bri{};
    bri.dwSize = sizeof(bri);
    DWORD riRc = BluetoothGetRadioInfo(hRadio, &bri);
    BOOL conn = BluetoothIsConnectable(hRadio);
    BluetoothFindRadioClose(hRadFind);
    CloseHandle(hRadio);
    if (riRc != ERROR_SUCCESS || bri.address.ullLong == 0 || !conn) return 12;

    std::printf("[unmod_m88_cxx23] OK: mswsock+dhcp(%s)+wlan(sig=%lu)+bth(mfg=0x%04x)\n",
                dom.c_str(), static_cast<unsigned long>(sig0), static_cast<unsigned>(bri.manufacturer));
    return 0x88;
}
