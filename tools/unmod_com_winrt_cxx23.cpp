/**
 * @file unmod_com_winrt_cxx23.cpp
 * @brief Unmodified Retail C++23 Modern COM & Windows Runtime (WinRT) Utility (Milestone 78).
 *
 * Compiled with stock MinGW-w64 C++23 (`-std=c++23 -O2 -static-libstdc++ -static-libgcc -lole32 -lruntimeobject`)
 * with ZERO MicaNT headers! Dynamically imports:
 *   - `api-ms-win-core-winrt-l1-1-0.dll`        -> API-Set v6 -> `combase.dll`
 *   - `api-ms-win-core-winrt-string-l1-1-0.dll` -> API-Set v6 -> `combase.dll`
 *   - `ole32.dll` (COM Apartments, RFC 4122 v4 GUIDs, MTA Usage, IClassFactory)
 *   - `ucrtbase.dll` & `kernel32.dll`
 *
 * Returns Exit Code 0x78 on 100% pass.
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef UNICODE
#define UNICODE
#endif

#include <windows.h>
#include <objbase.h>
#include <combaseapi.h>
#include <roapi.h>
#include <winstring.h>
#include <inspectable.h>

#include <atomic>
#include <cstring>
#include <iostream>
#include <string>

namespace {

// Custom test CLSID: {78A1B2C3-4D5E-4F60-8192-A3B4C5D6E7F8}
static const CLSID CLSID_M78RetailTestObject = {
    0x78A1B2C3u, 0x4D5Eu, 0x4F60u, {0x81, 0x92, 0xA3, 0xB4, 0xC5, 0xD6, 0xE7, 0xF8}
};

class M78TestObject final : public IUnknown {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualIID(riid, IID_IUnknown)) {
            *ppv = static_cast<IUnknown*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (r == 0) delete this;
        return r;
    }
private:
    std::atomic<ULONG> ref_{1};
};

class M78ClassFactory final : public IClassFactory {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { return --ref_; }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* pOuter, REFIID riid, void** ppv) override {
        if (pOuter) return CLASS_E_NOAGGREGATION;
        auto* obj = new M78TestObject();
        HRESULT hr = obj->QueryInterface(riid, ppv);
        obj->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL) override { return S_OK; }
private:
    std::atomic<ULONG> ref_{1};
};

} // namespace

int main() {
    // 1. WinRT RoInitialize(MTA) via api-ms-win-core-winrt-l1-1-0 -> combase.dll
    //    and cross-DLL apartment verification via ole32.dll CoGetApartmentType!
    HRESULT hrInit = RoInitialize(RO_INIT_MULTITHREADED);
    if (FAILED(hrInit)) {
        std::cout << "M78_UNMOD_COM_WINRT FAIL RoInitialize hr=" << std::hex << hrInit << "\n";
        return 1;
    }
    APTTYPE aptType = APTTYPE_CURRENT;
    APTTYPEQUALIFIER aptQual = APTTYPEQUALIFIER_NONE;
    HRESULT hrApt = CoGetApartmentType(&aptType, &aptQual);
    if (FAILED(hrApt) || aptType != APTTYPE_MTA) {
        std::cout << "M78_UNMOD_COM_WINRT FAIL CoGetApartmentType apt=" << static_cast<int>(aptType) << "\n";
        RoUninitialize();
        return 2;
    }

    // 2. WinRT HSTRING Operations via api-ms-win-core-winrt-string-l1-1-0 -> combase.dll
    HSTRING hLeft = nullptr;
    HSTRING hRight = nullptr;
    HSTRING hRef = nullptr;
    HSTRING hDup = nullptr;
    HSTRING hConcat = nullptr;
    HSTRING hSub = nullptr;
    HSTRING_HEADER hdrRef{};

    const wchar_t* kRightLiteral = L"-WinRT";
    bool hstrOk = SUCCEEDED(WindowsCreateString(L"MicaNT", 6, &hLeft)) &&
                  SUCCEEDED(WindowsCreateStringReference(kRightLiteral, 6, &hdrRef, &hRef)) &&
                  SUCCEEDED(WindowsDuplicateString(hRef, &hDup)) &&
                  SUCCEEDED(WindowsConcatString(hLeft, hDup, &hConcat)) &&
                  SUCCEEDED(WindowsSubstringWithSpecifiedLength(hConcat, 7, 5, &hSub));

    UINT32 concatLen = 0, subLen = 0;
    const wchar_t* concatBuf = WindowsGetStringRawBuffer(hConcat, &concatLen);
    const wchar_t* subBuf = WindowsGetStringRawBuffer(hSub, &subLen);
    INT32 cmpRes = 99;
    HRESULT hrCmp = WindowsCompareStringOrdinal(hLeft, hConcat, &cmpRes);
    hstrOk = hstrOk && SUCCEEDED(hrCmp) && cmpRes < 0 &&
             concatLen == 12 && std::wcscmp(concatBuf, L"MicaNT-WinRT") == 0 &&
             subLen == 5 && std::wcscmp(subBuf, L"WinRT") == 0;

    // Activate built-in WinRT class "Windows.Foundation.Uri"
    HSTRING hClass = nullptr;
    HSTRING_HEADER hdrClass{};
    const wchar_t* kUriClass = L"Windows.Foundation.Uri";
    IInspectable* pUri = nullptr;
    bool uriOk = SUCCEEDED(WindowsCreateStringReference(kUriClass, static_cast<UINT32>(std::wcslen(kUriClass)), &hdrClass, &hClass)) &&
                 SUCCEEDED(RoActivateInstance(hClass, &pUri)) && pUri != nullptr;
    if (pUri) pUri->Release();

    WindowsDeleteString(hSub);
    WindowsDeleteString(hConcat);
    WindowsDeleteString(hDup);
    WindowsDeleteString(hRight);
    WindowsDeleteString(hLeft);

    // 3. COM RFC 4122 v4 GUID round-trip + MTA usage + IClassFactory CoRegisterClassObject/CoCreateInstance
    GUID g1{}, g2{}, gParsed{};
    wchar_t gText[64]{};
    CO_MTA_USAGE_COOKIE mtaCookie = nullptr;
    bool guidOk = SUCCEEDED(CoCreateGuid(&g1)) &&
                  SUCCEEDED(CoCreateGuid(&g2)) &&
                  !IsEqualGUID(g1, g2) &&
                  ((g1.Data3 & 0xF000u) == 0x4000u) &&
                  StringFromGUID2(g1, gText, 64) == 39 &&
                  SUCCEEDED(CLSIDFromString(gText, &gParsed)) &&
                  IsEqualGUID(g1, gParsed) &&
                  SUCCEEDED(CoIncrementMTAUsage(&mtaCookie)) &&
                  mtaCookie != nullptr &&
                  SUCCEEDED(CoDecrementMTAUsage(mtaCookie));

    M78ClassFactory factory;
    DWORD regCookie = 0;
    IUnknown* pInst = nullptr;
    bool comOk = SUCCEEDED(CoRegisterClassObject(CLSID_M78RetailTestObject, &factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &regCookie)) &&
                 regCookie != 0 &&
                 SUCCEEDED(CoCreateInstance(CLSID_M78RetailTestObject, nullptr, CLSCTX_INPROC_SERVER, IID_IUnknown, reinterpret_cast<void**>(&pInst))) &&
                 pInst != nullptr;
    if (pInst) pInst->Release();
    if (regCookie) CoRevokeClassObject(regCookie);

    RoUninitialize();

    if (!hstrOk || !uriOk || !guidOk || !comOk) {
        std::cout << "M78_UNMOD_COM_WINRT FAIL hstr=" << hstrOk << " uri=" << uriOk
                  << " guid=" << guidOk << " com=" << comOk << "\n";
        return 3;
    }

    std::cout << "M78_UNMOD_COM_WINRT: apt=" << static_cast<int>(aptType)
              << " hstr=MicaNT-WinRT uri=OK guid=OK com=0x78\n";
    return 0x78;
}
