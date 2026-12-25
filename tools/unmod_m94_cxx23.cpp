// Unmodified retail C++23 4-DLL utility exercising stock Windows SDK headers:
//   <xaudio2.h> (xaudio2_9.dll 87th), <winldap.h> (wldap32.dll 88th),
//   <sql.h>/<sqlext.h> (odbc32.dll 89th), <winusb.h> (winusb.dll 90th - LANDMARK 90 DLLs!)
// ZERO MicaNT headers. Linked strictly against stock llvm-mingw import libs.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <xaudio2.h>
#include <winldap.h>
#include <sql.h>
#include <sqlext.h>
#include <winusb.h>
#include <cstdio>
#include <cstring>
#include <cwchar>

int main() {
    // 1. xaudio2_9.dll (87th): XAudio2Create + MasteringVoice + SourceVoice + SubmitSourceBuffer + GetState
    bool xa2Ok = false;
    IXAudio2* xa2 = nullptr;
    if (SUCCEEDED(XAudio2Create(&xa2, 0, XAUDIO2_DEFAULT_PROCESSOR)) && xa2) {
        IXAudio2MasteringVoice* mv = nullptr;
        if (SUCCEEDED(xa2->CreateMasteringVoice(&mv, 2, 48000, 0, nullptr, nullptr, AudioCategory_GameEffects)) && mv) {
            XAUDIO2_VOICE_DETAILS mvd{};
            mv->GetVoiceDetails(&mvd);
            DWORD chMask = 0;
            mv->GetChannelMask(&chMask);

            WAVEFORMATEX wfx{};
            wfx.wFormatTag      = WAVE_FORMAT_PCM;
            wfx.nChannels       = 2;
            wfx.nSamplesPerSec  = 48000;
            wfx.wBitsPerSample  = 16;
            wfx.nBlockAlign     = 4;
            wfx.nAvgBytesPerSec = 48000 * 4;

            IXAudio2SourceVoice* sv = nullptr;
            if (SUCCEEDED(xa2->CreateSourceVoice(&sv, &wfx, 0, XAUDIO2_DEFAULT_FREQ_RATIO, nullptr, nullptr, nullptr)) && sv) {
                BYTE pcm[1024]{};
                for (size_t i = 0; i < sizeof(pcm); ++i) pcm[i] = static_cast<BYTE>(i & 0xFF);
                void* ctxTag = reinterpret_cast<void*>(static_cast<uintptr_t>(0x94A0D100u));
                XAUDIO2_BUFFER xbuf{};
                xbuf.AudioBytes = sizeof(pcm);
                xbuf.pAudioData = pcm;
                xbuf.pContext   = ctxTag;

                sv->Start(0, XAUDIO2_COMMIT_NOW);
                HRESULT hrSub = sv->SubmitSourceBuffer(&xbuf, nullptr);
                XAUDIO2_VOICE_STATE st{};
                sv->GetState(&st, 0);
                sv->Stop(0, XAUDIO2_COMMIT_NOW);
                sv->DestroyVoice();

                xa2Ok = (mvd.InputChannels == 2 && mvd.InputSampleRate == 48000 && chMask == 0x3u &&
                         SUCCEEDED(hrSub) && st.BuffersQueued == 1u &&
                         st.SamplesPlayed == 256u && st.pCurrentBufferContext == ctxTag);
            }
            mv->DestroyVoice();
        }
        xa2->Release();
    }

    // 2. wldap32.dll (88th): ldap_initW + ldap_simple_bind_sW + ldap_search_sW + ldap_get_dnW + ldap_unbind
    bool ldapOk = false;
    wchar_t host[]   = L"dc1.micant.local";
    wchar_t bindDn[] = L"CN=Admin,DC=micant,DC=local";
    wchar_t bindPw[] = L"Sovereign94";
    wchar_t baseDn[] = L"DC=micant,DC=local";
    wchar_t fltStr[] = L"(objectClass=*)";
    LDAP* ld = ldap_initW(host, LDAP_PORT);
    if (ld) {
        ULONG bSt = ldap_simple_bind_sW(ld, bindDn, bindPw);
        LDAPMessage* res = nullptr;
        ULONG sSt = ldap_search_sW(ld, baseDn, LDAP_SCOPE_SUBTREE, fltStr, nullptr, 0, &res);
        if (bSt == LDAP_SUCCESS && sSt == LDAP_SUCCESS && res) {
            ULONG cnt = ldap_count_entries(ld, res);
            LDAPMessage* ent = ldap_first_entry(ld, res);
            wchar_t* dn = ent ? ldap_get_dnW(ld, ent) : nullptr;
            ldapOk = (cnt == 2u && dn && std::wcsstr(dn, L"MicaNT-DC") != nullptr);
            if (dn) ldap_memfreeW(dn);
            ldap_msgfree(res);
        }
        ldap_unbind(ld);
    }

    // 3. odbc32.dll (89th): SQLAllocHandle(ENV/DBC/STMT) + SQLDriverConnectW + SQLExecDirectW + SQLFetch + SQLGetData
    bool odbcOk = false;
    SQLHENV hEnv = nullptr;
    SQLHDBC hDbc = nullptr;
    SQLHSTMT hStmt = nullptr;
    if (SQLAllocHandle(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &hEnv) == SQL_SUCCESS && hEnv) {
        SQLSetEnvAttr(hEnv, SQL_ATTR_ODBC_VERSION, reinterpret_cast<SQLPOINTER>(SQL_OV_ODBC3), 0);
        if (SQLAllocHandle(SQL_HANDLE_DBC, hEnv, &hDbc) == SQL_SUCCESS && hDbc) {
            wchar_t connIn[] = L"DRIVER={MicaNT ODBC};SERVER=LOCAL;";
            wchar_t connOut[128]{};
            SQLSMALLINT outLen = 0;
            if (SQLDriverConnectW(hDbc, nullptr, connIn, SQL_NTS, connOut, 128, &outLen, SQL_DRIVER_NOPROMPT) == SQL_SUCCESS) {
                if (SQLAllocHandle(SQL_HANDLE_STMT, hDbc, &hStmt) == SQL_SUCCESS && hStmt) {
                    wchar_t sql[] = L"SELECT name, landmark FROM micant_status";
                    SQLSMALLINT cols = 0;
                    char c1[64]{}, c2[64]{};
                    SQLLEN i1 = 0, i2 = 0;
                    if (SQLExecDirectW(hStmt, sql, SQL_NTS) == SQL_SUCCESS &&
                        SQLNumResultCols(hStmt, &cols) == SQL_SUCCESS && cols == 2 &&
                        SQLFetch(hStmt) == SQL_SUCCESS &&
                        SQLGetData(hStmt, 1, SQL_C_CHAR, c1, sizeof(c1), &i1) == SQL_SUCCESS &&
                        SQLGetData(hStmt, 2, SQL_C_CHAR, c2, sizeof(c2), &i2) == SQL_SUCCESS &&
                        SQLFetch(hStmt) == SQL_NO_DATA) {
                        odbcOk = (std::strcmp(c1, "MicaNT-94") == 0 && std::strcmp(c2, "90-KnownDLLs") == 0);
                    }
                    SQLFreeHandle(SQL_HANDLE_STMT, hStmt);
                }
                SQLDisconnect(hDbc);
            }
            SQLFreeHandle(SQL_HANDLE_DBC, hDbc);
        }
        SQLFreeHandle(SQL_HANDLE_ENV, hEnv);
    }

    // 4. winusb.dll (90th - LANDMARK 90 KNOWN DLLs!): Init + QueryInterface/Pipe + ControlTransfer + Bulk Loopback
    bool wusbOk = false;
    WINUSB_INTERFACE_HANDLE hUsb = nullptr;
    if (WinUsb_Initialize(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x9401u)), &hUsb) && hUsb) {
        USB_INTERFACE_DESCRIPTOR idesc{};
        WINUSB_PIPE_INFORMATION pIn{}, pOut{};
        WINUSB_SETUP_PACKET setup{};
        setup.RequestType = 0x80;
        setup.Request     = 6; // GET_DESCRIPTOR
        setup.Value       = 0x0100;
        setup.Index       = 0;
        setup.Length      = 18;
        UCHAR devDesc[18]{};
        ULONG ctrlXfer = 0;
        UCHAR tx[12] = { 'M','i','c','a','N','T','9','4','U','S','B','!' };
        UCHAR rx[12]{};
        ULONG wrLen = 0, rdLen = 0;

        if (WinUsb_QueryInterfaceSettings(hUsb, 0, &idesc) &&
            WinUsb_QueryPipe(hUsb, 0, 0, &pIn) &&
            WinUsb_QueryPipe(hUsb, 0, 1, &pOut) &&
            WinUsb_ControlTransfer(hUsb, setup, devDesc, sizeof(devDesc), &ctrlXfer, nullptr) &&
            WinUsb_WritePipe(hUsb, pOut.PipeId, tx, sizeof(tx), &wrLen, nullptr) &&
            WinUsb_ReadPipe(hUsb, pIn.PipeId, rx, sizeof(rx), &rdLen, nullptr)) {
            wusbOk = (idesc.bNumEndpoints == 2 && pIn.PipeId == 0x81 && pOut.PipeId == 0x02 &&
                      pIn.MaximumPacketSize == 512 && ctrlXfer == 18 && devDesc[0] == 18 && devDesc[1] == 1 &&
                      wrLen == 12 && rdLen == 12 && std::memcmp(tx, rx, 12) == 0);
        }
        WinUsb_Free(hUsb);
    }

    std::printf("[unmod_m94_cxx23] xa2=%d ldap=%d odbc=%d wusb=%d\n",
                xa2Ok ? 1 : 0, ldapOk ? 1 : 0, odbcOk ? 1 : 0, wusbOk ? 1 : 0);
    std::fflush(stdout);
    return (xa2Ok && ldapOk && odbcOk && wusbOk) ? 0x94 : 1;
}
