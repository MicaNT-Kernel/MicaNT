// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m108_cxx23.cpp)
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <winsock.h>, <windows.h>, <webservices.h>, <compstui.h>, <mfapi.h>,
//   <mfidl.h>, <mfreadwrite.h>
// Links standard MinGW-w64 -lwebservices -lcompstui -lwsock32 -lmfreadwrite!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <winsock.h>
#include <windows.h>
#include <webservices.h>
#include <compstui.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <cstdio>
#include <cstring>

int main() {
    // 1. webservices.dll (143rd)
    WS_HEAP* heap = nullptr;
    WS_ERROR* err = nullptr;
    WS_MESSAGE* msg = nullptr;
    WS_CHANNEL* ch = nullptr;
    void* buf = nullptr;
    HRESULT w1 = WsCreateError(nullptr, 0u, &err);
    HRESULT w2 = WsCreateHeap(4096u, 0u, nullptr, 0u, &heap, err);
    HRESULT w3 = heap ? WsAlloc(heap, 128u, &buf, err) : E_FAIL;
    HRESULT w4 = WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, nullptr, 0u, &msg, err);
    HRESULT w5 = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, nullptr, 0u, nullptr, &ch, err);
    bool wsOk = (w1 == S_OK && err && w2 == S_OK && heap && w3 == S_OK && buf &&
                 w4 == S_OK && msg && w5 == S_OK && ch);
    if (ch) WsFreeChannel(ch);
    if (msg) WsFreeMessage(msg);
    if (heap) WsFreeHeap(heap);
    if (err) WsFreeError(err);

    // 2. compstui.dll (144th)
    HWND fakeDlg = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x1080u));
    BOOL c1 = SetCPSUIUserData(fakeDlg, 0xCAFE108u);
    ULONG_PTR c2 = GetCPSUIUserData(fakeDlg);
    DWORD cpsRes = 0u;
    LONG c3 = CommonPropertySheetUIW(nullptr, nullptr, 0, &cpsRes);
    bool cpsOk = (c1 == TRUE && c2 == 0xCAFE108u && c3 == 1 && cpsRes == 1u);

    // 3. wsock32.dll (145th)
    WSADATA wd{};
    int s1 = WSAStartup(MAKEWORD(1, 1), &wd);
    unsigned short pNet = htons(8080u);
    unsigned long ip = inet_addr("10.0.2.15");
    in_addr ia{}; ia.s_addr = ip;
    char* ipStr = inet_ntoa(ia);
    char host[32]{};
    int s2 = gethostname(host, sizeof(host));
    SOCKET sk = socket(AF_INET, SOCK_STREAM, 0);
    int s3 = (sk != INVALID_SOCKET) ? closesocket(sk) : -1;
    int s4 = WSACleanup();
    bool wskOk = (s1 == 0 && wd.wVersion == MAKEWORD(1, 1) && ntohs(pNet) == 8080u &&
                  ipStr != nullptr && std::strcmp(ipStr, "10.0.2.15") == 0 &&
                  s2 == 0 && std::strcmp(host, "MICANT") == 0 &&
                  sk != INVALID_SOCKET && s3 == 0 && s4 == 0);

    // 4. mfreadwrite.dll (146th)
    IMFSourceReader* sr = nullptr;
    IMFSinkWriter* sw = nullptr;
    HRESULT m1 = MFCreateSourceReaderFromURL(L"C:\\MicaNT\\demo.mp4", nullptr, &sr);
    BOOL sel = FALSE;
    HRESULT m2 = sr ? sr->GetStreamSelection(0u, &sel) : E_FAIL;
    DWORD stIdx = 0u, stFl = 0u; LONGLONG ts = 0; IMFSample* samp = nullptr;
    HRESULT m3 = sr ? sr->ReadSample(0u, 0u, &stIdx, &stFl, &ts, &samp) : E_FAIL;
    HRESULT m4 = MFCreateSinkWriterFromURL(L"C:\\MicaNT\\out.mp4", nullptr, nullptr, &sw);
    DWORD swIdx = 99u;
    HRESULT m5 = sw ? sw->AddStream(nullptr, &swIdx) : E_FAIL;
    HRESULT m6 = sw ? sw->BeginWriting() : E_FAIL;
    HRESULT m7 = sw ? sw->Finalize() : E_FAIL;
    bool mfOk = (m1 == S_OK && sr && m2 == S_OK && sel == TRUE && m3 == S_OK && (stFl & 2u) != 0u &&
                 m4 == S_OK && sw && m5 == S_OK && swIdx == 0u && m6 == S_OK && m7 == S_OK);
    if (sw) sw->Release();
    if (sr) sr->Release();

    if (wsOk && cpsOk && wskOk && mfOk) {
        std::printf("M108_UNMOD_OK ws=1 cps=1 wsk=%s mf=1\n", host);
        std::fflush(stdout);
        return 0x108;
    }
    std::printf("M108_UNMOD_FAIL ws=%d cps=%d wsk=%d mf=%d\n", wsOk ? 1 : 0, cpsOk ? 1 : 0, wskOk ? 1 : 0, mfOk ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
