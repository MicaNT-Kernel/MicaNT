// Unmodified retail C++23 4-DLL utility exercising stock Windows SDK headers:
//   <mfapi.h>/<mfobjects.h> (mfplat.dll 79th), <msi.h>/<msiquery.h> (msi.dll 80th!),
//   <tapi.h> (tapi32.dll 81st), <snmp.h> (snmpapi.dll 82nd)
// ZERO MicaNT headers. Linked strictly against stock llvm-mingw import libs.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mfapi.h>
#include <mfobjects.h>
#include <msi.h>
#include <msiquery.h>
#include <tapi.h>
#include <snmp.h>
#include <cstdio>
#include <cstring>
#include <cwchar>

int main() {
    // 1. mfplat.dll (79th): MFStartup + IMFMediaBuffer + IMFSample + IMFAttributes + MFllMulDiv + MFShutdown
    HRESULT hrMf = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    bool mfOk = false;
    if (SUCCEEDED(hrMf)) {
        IMFMediaBuffer* buf = nullptr;
        IMFSample* smp = nullptr;
        IMFAttributes* attr = nullptr;
        if (SUCCEEDED(MFCreateMemoryBuffer(256, &buf)) &&
            SUCCEEDED(MFCreateSample(&smp)) &&
            SUCCEEDED(MFCreateAttributes(&attr, 4))) {
            BYTE* ptr = nullptr;
            DWORD maxL = 0, curL = 0;
            if (SUCCEEDED(buf->Lock(&ptr, &maxL, &curL)) && ptr && maxL == 256) {
                std::memcpy(ptr, "MicaNT-MF-M92", 13);
                buf->Unlock();
                buf->SetCurrentLength(13);
            }
            smp->SetSampleTime(1000000LL);
            smp->SetSampleDuration(333333LL);
            smp->AddBuffer(buf);
            DWORD tot = 0, cnt = 0;
            LONGLONG st = 0;
            smp->GetTotalLength(&tot);
            smp->GetBufferCount(&cnt);
            smp->GetSampleTime(&st);

            GUID kTest = { 0x92920001u, 0x1000u, 0x4000u, {1,2,3,4,5,6,7,8} };
            attr->SetUINT32(kTest, 0xCAFE92u);
            UINT32 gotAttr = 0;
            attr->GetUINT32(kTest, &gotAttr);
            LONGLONG scaled = MFllMulDiv(1000LL, 90000LL, 1000LL, 0LL);

            mfOk = (tot == 13 && cnt == 1 && st == 1000000LL &&
                    gotAttr == 0xCAFE92u && scaled == 90000LL);
        }
        if (attr) attr->Release();
        if (smp)  smp->Release();
        if (buf)  buf->Release();
        MFShutdown();
    }

    // 2. msi.dll (80th — LANDMARK 80 KNOWN DLLs!): MsiCreateRecord + MsiFormatRecordW + MsiGetProductInfoW
    MSIHANDLE hRec = MsiCreateRecord(2);
    bool msiOk = false;
    if (hRec) {
        MsiRecordSetStringW(hRec, 0, L"Pkg=[1] Build=[2]");
        MsiRecordSetStringW(hRec, 1, L"MicaNT-M92");
        MsiRecordSetInteger(hRec, 2, 26100);
        wchar_t fmt[128]{};
        DWORD fmtLen = 128;
        UINT rc1 = MsiFormatRecordW(0, hRec, fmt, &fmtLen);
        wchar_t prod[128]{};
        DWORD prodLen = 128;
        UINT rc2 = MsiGetProductInfoW(L"{M92-MICANT}", L"ProductName", prod, &prodLen);
        int iv = MsiRecordGetInteger(hRec, 2);
        UINT rcClose = MsiCloseHandle(hRec);
        msiOk = (rc1 == ERROR_SUCCESS && std::wcsstr(fmt, L"Pkg=MicaNT-M92 Build=26100") != nullptr &&
                 rc2 == ERROR_SUCCESS && std::wcsstr(prod, L"MicaNT") != nullptr &&
                 iv == 26100 && rcClose == ERROR_SUCCESS);
    }

    // 3. tapi32.dll (81st): lineInitializeExW + lineNegotiateAPIVersion + lineGetDevCapsW + lineOpenW + lineClose + lineShutdown
    HLINEAPP hApp = 0;
    DWORD numDevs = 0;
    DWORD apiVer = 0x00020002u;
    LINEINITIALIZEEXPARAMS initP{};
    initP.dwTotalSize = sizeof(initP);
    initP.dwOptions = LINEINITIALIZEEXOPTION_USEEVENT;
    LONG tr1 = lineInitializeExW(&hApp, nullptr, nullptr, L"unmod_m92", &numDevs, &apiVer, &initP);
    bool tapiOk = false;
    if (tr1 == 0 && hApp && numDevs >= 2) {
        DWORD negVer = 0;
        LINEEXTENSIONID extId{};
        LONG tr2 = lineNegotiateAPIVersion(hApp, 0, 0x00010004u, 0x00020002u, &negVer, &extId);
        BYTE capsBuf[512]{};
        auto* caps = reinterpret_cast<LINEDEVCAPS*>(capsBuf);
        caps->dwTotalSize = sizeof(capsBuf);
        LONG tr3 = lineGetDevCapsW(hApp, 0, negVer, 0, caps);
        HLINE hLine = 0;
        LONG tr4 = lineOpenW(hApp, 0, &hLine, negVer, 0, 0, LINECALLPRIVILEGE_NONE, LINEMEDIAMODE_INTERACTIVEVOICE, nullptr);
        LONG tr5 = (tr4 == 0 && hLine) ? lineClose(hLine) : -1;
        LONG tr6 = lineShutdown(hApp);
        tapiOk = (tr2 == 0 && negVer == 0x00020002u && tr3 == 0 &&
                  caps->dwLineNameSize > 0 && tr4 == 0 && tr5 == 0 && tr6 == 0);
    }

    // 4. snmpapi.dll (82nd): SnmpUtilOidCpy + SnmpUtilOidAppend + SnmpUtilOidCmp + SnmpUtilOidToA + SnmpSvcGetUptime
    UINT baseIds[] = { 1, 3, 6, 1, 4, 1 };
    UINT sufIds[]  = { 311, 92 };
    AsnObjectIdentifier baseOid{ 6, baseIds };
    AsnObjectIdentifier sufOid{ 2, sufIds };
    AsnObjectIdentifier dstOid{ 0, nullptr };
    bool snmpOk = false;
    if (SnmpUtilOidCpy(&dstOid, &baseOid) && SnmpUtilOidAppend(&dstOid, &sufOid)) {
        const char* dotted = SnmpUtilOidToA(&dstOid);
        int cmpSame = SnmpUtilOidNCmp(&dstOid, &baseOid, 6);
        DWORD up = SnmpSvcGetUptime();
        snmpOk = (dotted && std::strcmp(dotted, "1.3.6.1.4.1.311.92") == 0 &&
                  cmpSame == 0 && up > 0);
        SnmpUtilOidFree(&dstOid);
    }

    std::printf("[unmod_m92_cxx23] mf=%d msi=%d tapi=%d snmp=%d\n",
                mfOk ? 1 : 0, msiOk ? 1 : 0, tapiOk ? 1 : 0, snmpOk ? 1 : 0);
    std::fflush(stdout);
    return (mfOk && msiOk && tapiOk && snmpOk) ? 0x92 : 1;
}
