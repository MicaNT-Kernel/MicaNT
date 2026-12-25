// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m106_cxx23.cpp)
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <winsock2.h>, <windows.h>, <objbase.h>, <winscard.h>, <mq.h>, <qos2.h>, <ndfapi.h>
// Links standard MinGW-w64 -lscarddlg -lmqrt -lqwave -lndfapi!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <winscard.h>
#include <mq.h>
#include <qos2.h>
#include <cstdio>
#include <cwchar>

using NDFHANDLE = PVOID;
extern "C" {
__declspec(dllimport) HRESULT WINAPI NdfCreateDNSIncident(LPCWSTR hostname, WORD querytype, NDFHANDLE* handle);
__declspec(dllimport) HRESULT WINAPI NdfExecuteDiagnosis(NDFHANDLE handle, HWND hwnd);
__declspec(dllimport) HRESULT WINAPI NdfCloseIncident(NDFHANDLE handle);
}

int main() {
    // 1. scarddlg.dll (135th)
    wchar_t rdr[64]{}, card[64]{};
    OPENCARDNAME_EXW ocn{};
    ocn.dwStructSize = sizeof(ocn);
    ocn.lpstrRdr = rdr; ocn.nMaxRdr = 64u;
    ocn.lpstrCard = card; ocn.nMaxCard = 64u;
    LONG sc1 = SCardUIDlgSelectCardW(&ocn);
    LONG sc2 = SCardDlgExtendedError();
    bool scOk = (sc1 == SCARD_S_SUCCESS && sc2 == 0 && ocn.dwActiveProtocol == SCARD_PROTOCOL_T1 && rdr[0] == L'M');

    // 2. mqrt.dll (136th)
    wchar_t fmt[128]{};
    DWORD fmtLen = 128u;
    HRESULT mq1 = MQPathNameToFormatName(L"micant\\private$\\q106", fmt, &fmtLen);
    QUEUEHANDLE hq = nullptr;
    HANDLE hcur = nullptr;
    HRESULT mq2 = MQOpenQueue(fmt, MQ_SEND_ACCESS | MQ_RECEIVE_ACCESS, MQ_DENY_NONE, &hq);
    HRESULT mq3 = hq ? MQSendMessage(hq, nullptr, MQ_NO_TRANSACTION) : E_FAIL;
    HRESULT mq4 = hq ? MQCreateCursor(hq, &hcur) : E_FAIL;
    HRESULT mq5 = hq ? MQReceiveMessage(hq, 0u, MQ_ACTION_RECEIVE, nullptr, nullptr, nullptr, hcur, MQ_NO_TRANSACTION) : E_FAIL;
    if (hcur) MQCloseCursor(hcur);
    if (hq) MQCloseQueue(hq);
    bool mqOk = (mq1 == MQ_OK && wcsncmp(fmt, L"DIRECT=OS:", 10) == 0 &&
                 mq2 == MQ_OK && hq && mq3 == MQ_OK && mq4 == MQ_OK && hcur && mq5 == MQ_OK);

    // 3. qwave.dll (137th)
    QOS_VERSION ver{ 1u, 0u };
    HANDLE hQos = nullptr;
    QOS_FLOWID fid = 0u;
    QOS_FLOW_FUNDAMENTALS fund{};
    ULONG fsz = sizeof(fund);
    bool qosOk = (QOSCreateHandle(&ver, &hQos) && hQos != nullptr &&
                  QOSAddSocketToFlow(hQos, INVALID_SOCKET, nullptr, QOSTrafficTypeAudioVideo, 0u, &fid) && fid >= 101u &&
                  QOSQueryFlow(hQos, fid, QOSQueryFlowFundamentals, &fsz, &fund, 0u, nullptr) &&
                  fund.BottleneckBandwidth == 1000000000ULL &&
                  QOSRemoveSocketFromFlow(hQos, INVALID_SOCKET, fid, 0u) &&
                  QOSCloseHandle(hQos));

    // 4. ndfapi.dll (138th)
    NDFHANDLE hNdf = nullptr;
    HRESULT n1 = NdfCreateDNSIncident(L"micant.sovereign", 1u, &hNdf);
    HRESULT n2 = hNdf ? NdfExecuteDiagnosis(hNdf, nullptr) : E_FAIL;
    HRESULT n3 = hNdf ? NdfCloseIncident(hNdf) : E_FAIL;
    bool ndfOk = (n1 == S_OK && hNdf != nullptr && n2 == S_OK && n3 == S_OK);

    if (scOk && mqOk && qosOk && ndfOk) {
        std::printf("M106_UNMOD_OK sc=1 mq=1 qos=%lu ndf=1\n", static_cast<unsigned long>(fid));
        std::fflush(stdout);
        return 0x106;
    }
    std::printf("M106_UNMOD_FAIL sc=%d mq=%d qos=%d ndf=%d\n", scOk ? 1 : 0, mqOk ? 1 : 0, qosOk ? 1 : 0, ndfOk ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
