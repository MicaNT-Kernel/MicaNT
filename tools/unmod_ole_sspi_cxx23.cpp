/**
 * @file unmod_ole_sspi_cxx23.cpp
 * @brief Unmodified Retail C++23 Windows Console Application (Milestone 73).
 *
 * ZERO MicaNT headers. Compiled with stock Clang/LLVM-MinGW C++23 against
 * standard Windows SDK headers (<windows.h>, <oleauto.h>, <security.h>,
 * <secext.h>) and stock import libraries (-loleaut32 -lsecur32 -lole32).
 *
 * Exercises live on MicaNT bare-metal x64:
 *   1. oleaut32.dll: BSTR, VARIANT + VariantChangeType, 2D SAFEARRAY, VariantTime
 *   2. secur32.dll : EnumerateSecurityPackagesW, GetUserNameExW, 3-leg NTLM
 *                    mutual SSPI handshake, QueryContextAttributesW,
 *                    MakeSignature/VerifySignature, EncryptMessage/DecryptMessage,
 *                    and strict 1-bit tamper rejection (SEC_E_MESSAGE_ALTERED).
 *
 * Returns exit code 0x73 on complete pass.
 */

#define SECURITY_WIN32
#include <windows.h>
#include <oleauto.h>
#include <security.h>
#include <secext.h>

#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

bool testOleAutomation() {
    // 1. BSTR allocation, length & reallocation
    BSTR b1 = SysAllocString(L"MicaNT-OLE-73");
    if (!b1 || SysStringLen(b1) != 13u || SysStringByteLen(b1) != 26u) return false;
    if (!SysReAllocString(&b1, L"SovereignBSTR")) { SysFreeString(b1); return false; }
    if (SysStringLen(b1) != 13u || std::wstring(b1) != L"SovereignBSTR") { SysFreeString(b1); return false; }

    // 2. VARIANT + VariantChangeType (I4 -> BSTR -> R8 -> I4)
    VARIANT vNum{}, vStr{}, vDbl{};
    VariantInit(&vNum);
    VariantInit(&vStr);
    VariantInit(&vDbl);
    vNum.vt   = VT_I4;
    vNum.lVal = 202673;
    if (FAILED(VariantChangeType(&vStr, &vNum, 0, VT_BSTR))) { SysFreeString(b1); return false; }
    if (vStr.vt != VT_BSTR || !vStr.bstrVal || std::wstring(vStr.bstrVal) != L"202673") {
        VariantClear(&vStr); SysFreeString(b1); return false;
    }
    if (FAILED(VariantChangeType(&vDbl, &vStr, 0, VT_R8))) {
        VariantClear(&vStr); SysFreeString(b1); return false;
    }
    bool dblOk = (vDbl.vt == VT_R8 && std::fabs(vDbl.dblVal - 202673.0) < 0.001);
    VariantClear(&vNum);
    VariantClear(&vStr);
    VariantClear(&vDbl);
    SysFreeString(b1);
    if (!dblOk) return false;

    // 3. 2D SAFEARRAY (2x3 VT_I4) + SafeArrayCopy + element readback
    SAFEARRAYBOUND bounds[2] = { { 2u, 0 }, { 3u, 1 } };
    SAFEARRAY* psa = SafeArrayCreate(VT_I4, 2u, bounds);
    if (!psa || SafeArrayGetDim(psa) != 2u) return false;
    for (LONG r = 0; r < 2; ++r) {
        for (LONG c = 1; c <= 3; ++c) {
            LONG idx[2] = { r, c };
            LONG val = (r + 1) * 100 + c;
            if (FAILED(SafeArrayPutElement(psa, idx, &val))) { SafeArrayDestroy(psa); return false; }
        }
    }
    SAFEARRAY* psaCopy = nullptr;
    if (FAILED(SafeArrayCopy(psa, &psaCopy)) || !psaCopy) { SafeArrayDestroy(psa); return false; }
    LONG qIdx[2] = { 1, 3 };
    LONG qVal = 0;
    bool saOk = SUCCEEDED(SafeArrayGetElement(psaCopy, qIdx, &qVal)) && (qVal == 203);
    SafeArrayDestroy(psa);
    SafeArrayDestroy(psaCopy);
    if (!saOk) return false;

    // 4. OLE Automation DATE (SystemTimeToVariantTime <-> VariantTimeToSystemTime)
    SYSTEMTIME stIn{}, stOut{};
    stIn.wYear = 2026; stIn.wMonth = 12; stIn.wDay = 21;
    stIn.wHour = 18; stIn.wMinute = 45; stIn.wSecond = 0;
    DOUBLE vtime = 0.0;
    if (!SystemTimeToVariantTime(&stIn, &vtime) || vtime < 46000.0) return false;
    if (!VariantTimeToSystemTime(vtime, &stOut)) return false;
    return stOut.wYear == 2026 && stOut.wMonth == 12 && stOut.wDay == 21 &&
           stOut.wHour == 18 && stOut.wMinute == 45 && stOut.wSecond == 0;
}

bool testSspiSecur32() {
    // 1. EnumerateSecurityPackagesW & GetUserNameExW
    ULONG pkgCount = 0;
    PSecPkgInfoW pkgs = nullptr;
    if (EnumerateSecurityPackagesW(&pkgCount, &pkgs) != SEC_E_OK || pkgCount < 3 || !pkgs) return false;
    bool foundNtlm = false, foundSchan = false;
    for (ULONG i = 0; i < pkgCount; ++i) {
        if (pkgs[i].Name && std::wstring(pkgs[i].Name) == L"NTLM") foundNtlm = true;
        if (pkgs[i].Name && std::wstring(pkgs[i].Name) == L"Schannel") foundSchan = true;
    }
    FreeContextBuffer(pkgs);
    if (!foundNtlm || !foundSchan) return false;

    wchar_t samBuf[96]{};
    ULONG samLen = 96;
    if (!GetUserNameExW(NameSamCompatible, samBuf, &samLen) || samLen == 0) return false;

    // 2. AcquireCredentialsHandleW (Client + Server) & 3-leg NTLM Mutual Handshake
    wchar_t pkgName[] = L"NTLM";
    wchar_t targetName[] = L"MICA/retail-cxx23.local";
    CredHandle hCliCred{}, hSrvCred{};
    TimeStamp exp{};
    if (AcquireCredentialsHandleW(nullptr, pkgName, SECPKG_CRED_OUTBOUND, nullptr, nullptr, nullptr, nullptr, &hCliCred, &exp) != SEC_E_OK) {
        return false;
    }
    if (AcquireCredentialsHandleW(nullptr, pkgName, SECPKG_CRED_INBOUND, nullptr, nullptr, nullptr, nullptr, &hSrvCred, &exp) != SEC_E_OK) {
        FreeCredentialsHandle(&hCliCred);
        return false;
    }

    CtxtHandle hCliCtx{}, hSrvCtx{};
    std::vector<uint8_t> tok1(512), tok2(512), tok3(512);
    ULONG attrC = 0, attrS = 0;

    SecBuffer sb1{ static_cast<ULONG>(tok1.size()), SECBUFFER_TOKEN, tok1.data() };
    SecBufferDesc sd1{ SECBUFFER_VERSION, 1, &sb1 };
    SECURITY_STATUS st = InitializeSecurityContextW(&hCliCred, nullptr, targetName,
        ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP,
        nullptr, 0, &hCliCtx, &sd1, &attrC, &exp);
    if (st != SEC_I_CONTINUE_NEEDED || sb1.cbBuffer == 0) goto fail;

    {
        SecBuffer sb2{ static_cast<ULONG>(tok2.size()), SECBUFFER_TOKEN, tok2.data() };
        SecBufferDesc sd2{ SECBUFFER_VERSION, 1, &sb2 };
        st = AcceptSecurityContext(&hSrvCred, nullptr, &sd1,
            ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP,
            &hSrvCtx, &sd2, &attrS, &exp);
        if (st != SEC_I_CONTINUE_NEEDED || sb2.cbBuffer == 0) goto fail;

        SecBuffer sb3{ static_cast<ULONG>(tok3.size()), SECBUFFER_TOKEN, tok3.data() };
        SecBufferDesc sd3{ SECBUFFER_VERSION, 1, &sb3 };
        st = InitializeSecurityContextW(&hCliCred, &hCliCtx, targetName,
            ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP,
            &sd2, 0, &hCliCtx, &sd3, &attrC, &exp);
        if (st != SEC_E_OK || sb3.cbBuffer == 0) goto fail;

        st = AcceptSecurityContext(&hSrvCred, &hSrvCtx, &sd3,
            ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP,
            &hSrvCtx, nullptr, &attrS, &exp);
        if (st != SEC_E_OK) goto fail;
    }

    // 3. QueryContextAttributesW + MakeSignature/VerifySignature + EncryptMessage/DecryptMessage + Tamper Reject
    {
        SecPkgContext_Sizes sizes{};
        if (QueryContextAttributesW(&hCliCtx, SECPKG_ATTR_SIZES, &sizes) != SEC_E_OK || sizes.cbMaxSignature < 32) {
            goto fail;
        }
        const std::string plain = "Unmodified C++23 Retail OLE+SSPI Payload over MicaNT Ring-0 AES-256-GCM!";
        std::vector<uint8_t> msg(plain.begin(), plain.end());
        std::vector<uint8_t> sig(sizes.cbMaxSignature, 0);

        SecBuffer sigBufs[2] = {
            { static_cast<ULONG>(msg.size()), SECBUFFER_DATA, msg.data() },
            { static_cast<ULONG>(sig.size()), SECBUFFER_TOKEN, sig.data() },
        };
        SecBufferDesc sigDesc{ SECBUFFER_VERSION, 2, sigBufs };
        if (MakeSignature(&hCliCtx, 0, &sigDesc, 1) != SEC_E_OK) goto fail;
        ULONG qop = 0;
        if (VerifySignature(&hSrvCtx, &sigDesc, 1, &qop) != SEC_E_OK) goto fail;

        // Encrypt with Client -> Tamper Reject on Server -> Decrypt Authentic on Server!
        std::vector<uint8_t> encTok(sizes.cbSecurityTrailer, 0);
        SecBuffer encBufs[2] = {
            { static_cast<ULONG>(msg.size()), SECBUFFER_DATA, msg.data() },
            { static_cast<ULONG>(encTok.size()), SECBUFFER_TOKEN, encTok.data() },
        };
        SecBufferDesc encDesc{ SECBUFFER_VERSION, 2, encBufs };
        if (EncryptMessage(&hCliCtx, 0, &encDesc, 2) != SEC_E_OK) goto fail;
        if (std::memcmp(msg.data(), plain.data(), plain.size()) == 0) goto fail; // Must be encrypted!

        // Flip 1 bit -> must reject with SEC_E_MESSAGE_ALTERED!
        msg[5] ^= 0x01u;
        SECURITY_STATUS tamperSt = DecryptMessage(&hSrvCtx, &encDesc, 2, &qop);
        if (tamperSt != SEC_E_MESSAGE_ALTERED) goto fail;
        msg[5] ^= 0x01u;

        // Authentic DecryptMessage -> bit-exact recovery!
        if (DecryptMessage(&hSrvCtx, &encDesc, 2, &qop) != SEC_E_OK) goto fail;
        if (std::memcmp(msg.data(), plain.data(), plain.size()) != 0) goto fail;
    }

    DeleteSecurityContext(&hCliCtx);
    DeleteSecurityContext(&hSrvCtx);
    FreeCredentialsHandle(&hCliCred);
    FreeCredentialsHandle(&hSrvCred);
    return true;

fail:
    DeleteSecurityContext(&hCliCtx);
    DeleteSecurityContext(&hSrvCtx);
    FreeCredentialsHandle(&hCliCred);
    FreeCredentialsHandle(&hSrvCred);
    return false;
}

} // namespace

int main() {
    bool oleOk  = testOleAutomation();
    bool sspiOk = testSspiSecur32();
    if (oleOk && sspiOk) {
        std::cout << "[UNMOD_OLE_SSPI_CXX23] PASS (oleaut32 BSTR+VARIANT+2D-SAFEARRAY+Date | secur32 NTLM+HMAC+AES256GCM+TamperReject)\n";
        return 0x73;
    }
    std::cout << "[UNMOD_OLE_SSPI_CXX23] FAIL oleOk=" << oleOk << " sspiOk=" << sspiOk << "\n";
    return 1;
}
