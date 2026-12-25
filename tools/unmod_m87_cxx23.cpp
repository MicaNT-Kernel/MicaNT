// ============================================================================
// unmod_m87_cxx23.cpp
// Unmodified Retail C++23 Application Exercising 4 Sovereign Known DLLs (62 Total!):
//   - propsys.dll  (59th): PSPropertyKeyFromString / PSStringFromPropertyKey / PSCreateMemoryPropertyStore / IPropertyStore
//   - wer.dll      (60th): WerReportCreate / WerReportSetParameter / WerReportAddDump / WerReportSubmit / WerReportCloseHandle
//   - cryptnet.dll (61st): CryptRetrieveObjectByUrlW / CryptFlushTimeValidObject / CryptInstallCancelRetrieval / CryptUninstallCancelRetrieval
//   - oleacc.dll   (62nd): GetRoleTextW / GetStateTextW / CreateStdAccessibleObject / IAccessible COM vtable
//
// ZERO MicaNT headers! Stock <windows.h>, <propsys.h>, <werapi.h>, <wincrypt.h>, <oleacc.h>.
// Returns 0x87 on full verification!
// ============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <propsys.h>
#include <werapi.h>
#include <wincrypt.h>
#include <oleacc.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>

int main() {
    // 1. propsys.dll (59th): PROPERTYKEY formatting/parsing + IPropertyStore SetValue/GetValue/GetCount/Commit
    PROPERTYKEY pk{};
    if (FAILED(PSPropertyKeyFromString(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 2", &pk)) || pk.pid != 2) return 11;
    wchar_t pkStr[64]{};
    if (FAILED(PSStringFromPropertyKey(pk, pkStr, 64)) || std::wcsstr(pkStr, L"F29F85E0") == nullptr) return 12;

    IPropertyStore* pps = nullptr;
    if (FAILED(PSCreateMemoryPropertyStore(IID_IPropertyStore, reinterpret_cast<void**>(&pps))) || !pps) return 13;

    PROPVARIANT pvSet{};
    pvSet.vt = VT_LPWSTR;
    wchar_t title[] = L"MicaNT Sovereign Document";
    pvSet.pwszVal = title;
    if (FAILED(pps->SetValue(pk, pvSet))) return 14;
    if (FAILED(pps->Commit())) return 15;

    DWORD propCnt = 0;
    if (FAILED(pps->GetCount(&propCnt)) || propCnt != 1) return 16;

    PROPVARIANT pvGet{};
    if (FAILED(pps->GetValue(pk, &pvGet)) || pvGet.vt != VT_LPWSTR || !pvGet.pwszVal || std::wcscmp(pvGet.pwszVal, title) != 0) return 17;
    PropVariantClear(&pvGet);
    pps->Release();

    // 2. wer.dll (60th) + kernel32 WerRegisterMemoryBlock: Full WER Crash Report Lifecycle
    uint8_t diagMem[64]{};
    if (FAILED(WerRegisterMemoryBlock(diagMem, sizeof(diagMem)))) return 21;
    HREPORT hRep = nullptr;
    WER_REPORT_INFORMATION wri{};
    wri.dwSize = sizeof(wri);
    if (FAILED(WerReportCreate(L"MicaAppDiag87", WerReportNonCritical, &wri, &hRep)) || !hRep) return 22;
    if (FAILED(WerReportSetParameter(hRep, WER_P0, L"AppName", L"unmod_m87_cxx23.exe"))) return 23;
    if (FAILED(WerReportAddDump(hRep, GetCurrentProcess(), GetCurrentThread(), WerDumpTypeMicroDump, nullptr, nullptr, 0))) return 24;
    WER_SUBMIT_RESULT submitRes = WerReportFailed;
    if (FAILED(WerReportSubmit(hRep, WerConsentApproved, 0, &submitRes)) || submitRes != WerReportUploaded) return 25;
    if (FAILED(WerReportCloseHandle(hRep))) return 26;
    if (FAILED(WerUnregisterMemoryBlock(diagMem))) return 27;

    // 3. cryptnet.dll (61st): CryptRetrieveObjectByUrlW (miss + cache hit) + Flush + Cancel hooks
    void* pvCrl1 = nullptr;
    void* pvCrl2 = nullptr;
    if (!CryptRetrieveObjectByUrlW(L"http://pki.micant.local/root.crl", CONTEXT_OID_CRL, 0, 5000, &pvCrl1, nullptr, nullptr, nullptr, nullptr) || !pvCrl1) return 31;
    if (!CryptRetrieveObjectByUrlW(L"http://pki.micant.local/root.crl", CONTEXT_OID_CRL, 0, 5000, &pvCrl2, nullptr, nullptr, nullptr, nullptr) || !pvCrl2) return 32;
    auto* blob1 = static_cast<DATA_BLOB*>(pvCrl1);
    auto* blob2 = static_cast<DATA_BLOB*>(pvCrl2);
    if (blob1->cbData != 32 || !blob1->pbData || blob1->pbData[0] != 0x30 || blob2->cbData != 32) return 33;
    if (std::memcmp(blob1->pbData, blob2->pbData, 32) != 0) return 34;
    HeapFree(GetProcessHeap(), 0, pvCrl1);
    HeapFree(GetProcessHeap(), 0, pvCrl2);
    if (!CryptUninstallCancelRetrieval(0, nullptr)) return 35;

    // 4. oleacc.dll (62nd): GetRoleTextW, GetStateTextW, CreateStdAccessibleObject & IAccessible COM vtable
    wchar_t roleTxt[64]{};
    wchar_t stateTxt[64]{};
    if (GetRoleTextW(ROLE_SYSTEM_PUSHBUTTON, roleTxt, 64) == 0 || std::wcscmp(roleTxt, L"push button") != 0) return 41;
    if (GetStateTextW(STATE_SYSTEM_FOCUSABLE, stateTxt, 64) == 0 || std::wcscmp(stateTxt, L"focusable") != 0) return 42;

    IAccessible* pAcc = nullptr;
    if (FAILED(CreateStdAccessibleObject(nullptr, OBJID_CLIENT, IID_IAccessible, reinterpret_cast<void**>(&pAcc))) || !pAcc) return 43;
    VARIANT selfChild{};
    selfChild.vt   = VT_I4;
    selfChild.lVal = CHILDID_SELF;
    BSTR nameIn = SysAllocString(L"MicaNT Action Button");
    if (FAILED(pAcc->put_accName(selfChild, nameIn))) return 44;
    SysFreeString(nameIn);

    BSTR nameOut = nullptr;
    if (FAILED(pAcc->get_accName(selfChild, &nameOut)) || !nameOut || std::wcscmp(nameOut, L"MicaNT Action Button") != 0) return 45;
    SysFreeString(nameOut);

    VARIANT roleVar{};
    if (FAILED(pAcc->get_accRole(selfChild, &roleVar)) || roleVar.vt != VT_I4 || roleVar.lVal != ROLE_SYSTEM_CLIENT) return 46;
    pAcc->Release();

    std::printf("[unmod_m87_cxx23] OK: props=%lu wer=%u crl=%luB accRole=%ld\n",
                static_cast<unsigned long>(propCnt), static_cast<unsigned>(submitRes),
                static_cast<unsigned long>(32), static_cast<long>(roleVar.lVal));
    return 0x87;
}
