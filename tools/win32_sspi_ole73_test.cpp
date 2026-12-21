/**
 * @file win32_sspi_ole73_test.cpp
 * @brief Milestone 73 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        Sovereign oleaut32.dll (27th Known DLL: BSTR/VARIANT/SAFEARRAY/Date),
 *        Sovereign secur32.dll (28th Known DLL: Ring-0 SSPI Negotiate/NTLM/Schannel over CNG HMAC-SHA256 & AES-256-GCM),
 *        AP-Core SSPI & Auto-Reclaim, Unmodified Retail C++23 OLE/SSPI App, & Landmark 216-Export WDK!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/sspi_ole.hpp"

extern "C" {

struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct Win64SafeArrayBound { uint32_t cElements; int32_t lLbound; };
struct Win64SafeArray {
    uint16_t cDims, fFeatures; uint32_t cbElements, cLocks, pad0;
    void* pvData; Win64SafeArrayBound rgsabound[1];
};
struct Win64Variant {
    uint16_t vt, r1, r2, r3;
    union {
        int64_t llVal; int32_t lVal; double dblVal; int16_t boolVal;
        wchar_t* bstrVal; Win64SafeArray* parray; void* byref; uint64_t raw[2];
    };
};
struct Win64SystemTime {
    uint16_t wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
};

struct Win64SecHandle { uint64_t dwLower; uint64_t dwUpper; };
struct Win64SecBuffer { uint32_t cbBuffer; uint32_t BufferType; void* pvBuffer; };
struct Win64SecBufferDesc { uint32_t ulVersion; uint32_t cBuffers; Win64SecBuffer* pBuffers; };
struct Win64SecPkgInfoW {
    uint32_t fCapabilities; uint16_t wVersion, wRPCID; uint32_t cbMaxToken, pad0;
    wchar_t* Name; wchar_t* Comment;
};
struct Win64SecPkgInfoA {
    uint32_t fCapabilities; uint16_t wVersion, wRPCID; uint32_t cbMaxToken, pad0;
    char* Name; char* Comment;
};
struct Win64SecPkgContextSizes { uint32_t cbMaxToken, cbMaxSignature, cbBlockSize, cbSecurityTrailer; };
struct Win64SecPkgContextStreamSizes { uint32_t cbHeader, cbTrailer, cbMaximumMessage, cBuffers, cbBlockSize; };
struct Win64SecPkgContextNamesW { wchar_t* sUserName; };
struct Win64SecPkgContextSessionKey { uint32_t SessionKeyLength, pad0; uint8_t* SessionKey; };
struct Win64LsaString { uint16_t Length, MaximumLength; uint32_t pad0; char* Buffer; };

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags,
    void* env, const wchar_t* cwd, void* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QuerySspiOle73TelemetryMica(micant::abi::MicaSspiOle73Telemetry* outTel) noexcept;

// --- Dynamic Imports: advapi32.dll (Live Registry Readback of Ring-0 ZwSetValueKey!) ---
__declspec(dllimport) int32_t  RegOpenKeyExW(void* hKey, const wchar_t* lpSubKey, uint32_t ulOptions, uint32_t samDesired, void** phkResult) noexcept;
__declspec(dllimport) int32_t  RegQueryValueExW(void* hKey, const wchar_t* lpValueName, uint32_t* lpReserved, uint32_t* lpType, uint8_t* lpData, uint32_t* lpcbData) noexcept;
__declspec(dllimport) int32_t  RegCloseKey(void* hKey) noexcept;

// --- Dynamic Imports: oleaut32.dll (27th Known DLL!) ---
__declspec(dllimport) wchar_t* SysAllocString(const wchar_t* psz) noexcept;
__declspec(dllimport) wchar_t* SysAllocStringLen(const wchar_t* strIn, uint32_t ui) noexcept;
__declspec(dllimport) int32_t  SysReAllocString(wchar_t** pbstr, const wchar_t* psz) noexcept;
__declspec(dllimport) void     SysFreeString(wchar_t* bstr) noexcept;
__declspec(dllimport) uint32_t SysStringLen(wchar_t* bstr) noexcept;
__declspec(dllimport) uint32_t SysStringByteLen(wchar_t* bstr) noexcept;
__declspec(dllimport) void     VariantInit(Win64Variant* v) noexcept;
__declspec(dllimport) int32_t  VariantClear(Win64Variant* v) noexcept;
__declspec(dllimport) int32_t  VariantCopy(Win64Variant* d, const Win64Variant* s) noexcept;
__declspec(dllimport) int32_t  VariantCopyInd(Win64Variant* d, const Win64Variant* s) noexcept;
__declspec(dllimport) int32_t  VariantChangeType(Win64Variant* d, const Win64Variant* s, uint16_t flags, uint16_t vt) noexcept;
__declspec(dllimport) int32_t  VarI4FromStr(const wchar_t* s, uint32_t lcid, uint32_t flags, int32_t* out) noexcept;
__declspec(dllimport) int32_t  VarBstrFromR8(double d, uint32_t lcid, uint32_t flags, wchar_t** out) noexcept;
__declspec(dllimport) Win64SafeArray* SafeArrayCreate(uint16_t vt, uint32_t cDims, const Win64SafeArrayBound* bounds) noexcept;
__declspec(dllimport) Win64SafeArray* SafeArrayCreateVector(uint16_t vt, int32_t lLbound, uint32_t cElements) noexcept;
__declspec(dllimport) int32_t  SafeArrayDestroy(Win64SafeArray* psa) noexcept;
__declspec(dllimport) int32_t  SafeArrayCopy(Win64SafeArray* psa, Win64SafeArray** ppsaOut) noexcept;
__declspec(dllimport) uint32_t SafeArrayGetDim(Win64SafeArray* psa) noexcept;
__declspec(dllimport) int32_t  SafeArrayGetVartype(Win64SafeArray* psa, uint16_t* pvt) noexcept;
__declspec(dllimport) int32_t  SafeArrayGetLBound(Win64SafeArray* psa, uint32_t nDim, int32_t* plLbound) noexcept;
__declspec(dllimport) int32_t  SafeArrayGetUBound(Win64SafeArray* psa, uint32_t nDim, int32_t* plUbound) noexcept;
__declspec(dllimport) int32_t  SafeArrayLock(Win64SafeArray* psa) noexcept;
__declspec(dllimport) int32_t  SafeArrayUnlock(Win64SafeArray* psa) noexcept;
__declspec(dllimport) int32_t  SafeArrayPutElement(Win64SafeArray* psa, const int32_t* rgIndices, void* pv) noexcept;
__declspec(dllimport) int32_t  SafeArrayGetElement(Win64SafeArray* psa, const int32_t* rgIndices, void* pv) noexcept;
__declspec(dllimport) int32_t  VectorFromBstr(wchar_t* bstr, Win64SafeArray** ppsa) noexcept;
__declspec(dllimport) int32_t  BstrFromVector(Win64SafeArray* psa, wchar_t** pbstr) noexcept;
__declspec(dllimport) int32_t  SystemTimeToVariantTime(const Win64SystemTime* st, double* vtime) noexcept;
__declspec(dllimport) int32_t  VariantTimeToSystemTime(double vtime, Win64SystemTime* st) noexcept;

// --- Dynamic Imports: secur32.dll (28th Known DLL!) ---
__declspec(dllimport) int32_t  FreeContextBuffer(void* pv) noexcept;
__declspec(dllimport) int32_t  EnumerateSecurityPackagesW(uint32_t* pc, Win64SecPkgInfoW** pp) noexcept;
__declspec(dllimport) int32_t  EnumerateSecurityPackagesA(uint32_t* pc, Win64SecPkgInfoA** pp) noexcept;
__declspec(dllimport) int32_t  QuerySecurityPackageInfoW(const wchar_t* name, Win64SecPkgInfoW** pp) noexcept;
__declspec(dllimport) int32_t  AcquireCredentialsHandleW(
    const wchar_t* princ, const wchar_t* pkg, uint32_t use, void* lid, void* auth, void* fn, void* arg,
    Win64SecHandle* phCred, uint64_t* exp
) noexcept;
__declspec(dllimport) int32_t  FreeCredentialsHandle(Win64SecHandle* phCred) noexcept;
__declspec(dllimport) int32_t  InitializeSecurityContextW(
    Win64SecHandle* phCred, Win64SecHandle* phCtx, const wchar_t* target, uint32_t req,
    uint32_t r1, uint32_t rep, Win64SecBufferDesc* inD, uint32_t r2,
    Win64SecHandle* phNew, Win64SecBufferDesc* outD, uint32_t* attr, uint64_t* exp
) noexcept;
__declspec(dllimport) int32_t  AcceptSecurityContext(
    Win64SecHandle* phCred, Win64SecHandle* phCtx, Win64SecBufferDesc* inD, uint32_t req,
    uint32_t rep, Win64SecHandle* phNew, Win64SecBufferDesc* outD, uint32_t* attr, uint64_t* exp
) noexcept;
__declspec(dllimport) int32_t  DeleteSecurityContext(Win64SecHandle* phCtx) noexcept;
__declspec(dllimport) int32_t  QueryContextAttributesW(Win64SecHandle* phCtx, uint32_t attr, void* buf) noexcept;
__declspec(dllimport) int32_t  MakeSignature(Win64SecHandle* phCtx, uint32_t qop, Win64SecBufferDesc* msg, uint32_t seq) noexcept;
__declspec(dllimport) int32_t  VerifySignature(Win64SecHandle* phCtx, Win64SecBufferDesc* msg, uint32_t seq, uint32_t* qop) noexcept;
__declspec(dllimport) int32_t  EncryptMessage(Win64SecHandle* phCtx, uint32_t qop, Win64SecBufferDesc* msg, uint32_t seq) noexcept;
__declspec(dllimport) int32_t  DecryptMessage(Win64SecHandle* phCtx, Win64SecBufferDesc* msg, uint32_t seq, uint32_t* qop) noexcept;
__declspec(dllimport) uint8_t  GetUserNameExW(uint32_t fmt, wchar_t* buf, uint32_t* nSize) noexcept;
__declspec(dllimport) int32_t  LsaConnectUntrusted(void** hLsa) noexcept;
__declspec(dllimport) int32_t  LsaLookupAuthenticationPackage(void* hLsa, const Win64LsaString* name, uint32_t* pkgId) noexcept;
__declspec(dllimport) int32_t  LsaDeregisterLogonProcess(void* hLsa) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

namespace {

static char   s_outBuf[512]{};
static size_t s_outLen = 0u;
static void AppCh(char c) noexcept { if (s_outLen + 1u < sizeof(s_outBuf)) s_outBuf[s_outLen++] = c; }
static void AppStr(const char* s) noexcept { while (*s) AppCh(*s++); }
static void Flush(void* hOut) noexcept {
    if (s_outLen > 0u) {
        uint32_t wr = 0u;
        WriteFile(hOut, s_outBuf, static_cast<uint32_t>(s_outLen), &wr, nullptr);
        s_outLen = 0u;
    }
}
static void AppDec(uint64_t v) noexcept {
    char tmp[24]{}; size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
    while (n > 0u) AppCh(tmp[--n]);
}
static void AppHex(uint64_t v, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppStr("0x");
    for (uint32_t i = 0u; i < digits; ++i) AppCh(kHex[(v >> ((digits - 1u - i) * 4u)) & 0xFu]);
}
static bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == 0 && b[i] == 0;
}
static bool WContains(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (needle[j] == 0) return true;
    }
    return false;
}
static bool ContainsStr(const char* hay, size_t hayLen, const char* needle) noexcept {
    size_t nLen = 0u; while (needle[nLen]) ++nLen;
    if (nLen == 0u || hayLen < nLen) return false;
    for (size_t i = 0u; i + nLen <= hayLen; ++i) {
        bool m = true;
        for (size_t j = 0u; j < nLen; ++j) if (hay[i + j] != needle[j]) { m = false; break; }
        if (m) return true;
    }
    return false;
}
static bool MemEq(const void* a, const void* b, size_t n) noexcept {
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = static_cast<const uint8_t*>(b);
    for (size_t i = 0u; i < n; ++i) if (pa[i] != pb[i]) return false;
    return true;
}

static bool DoSspiHandshake(
    const wchar_t* pkgName,
    const wchar_t* targetName,
    Win64SecHandle& hCliCred,
    Win64SecHandle& hSrvCred,
    Win64SecHandle& hCliCtx,
    Win64SecHandle& hSrvCtx
) noexcept {
    uint64_t exp = 0ULL;
    if (AcquireCredentialsHandleW(nullptr, pkgName, 2u /*OUTBOUND*/, nullptr, nullptr, nullptr, nullptr, &hCliCred, &exp) != 0) return false;
    if (AcquireCredentialsHandleW(nullptr, pkgName, 1u /*INBOUND*/, nullptr, nullptr, nullptr, nullptr, &hSrvCred, &exp) != 0) {
        FreeCredentialsHandle(&hCliCred);
        return false;
    }

    uint8_t tok1[256]{}, tok2[256]{}, tok3[256]{};
    Win64SecBuffer sb1{ sizeof(tok1), 2u, tok1 };
    Win64SecBufferDesc sd1{ 0u, 1u, &sb1 };
    uint32_t attrC = 0u, attrS = 0u;
    int32_t st = InitializeSecurityContextW(&hCliCred, nullptr, targetName, 0x10010u, 0u, 0x10u, nullptr, 0u, &hCliCtx, &sd1, &attrC, &exp);
    if (static_cast<uint32_t>(st) != micant::abi::MICA_SEC_I_CONTINUE_NEEDED || sb1.cbBuffer != 128u) return false;

    Win64SecBuffer sb2{ sizeof(tok2), 2u, tok2 };
    Win64SecBufferDesc sd2{ 0u, 1u, &sb2 };
    st = AcceptSecurityContext(&hSrvCred, nullptr, &sd1, 0x10010u, 0x10u, &hSrvCtx, &sd2, &attrS, &exp);
    if (static_cast<uint32_t>(st) != micant::abi::MICA_SEC_I_CONTINUE_NEEDED || sb2.cbBuffer != 128u) return false;

    Win64SecBuffer sb3{ sizeof(tok3), 2u, tok3 };
    Win64SecBufferDesc sd3{ 0u, 1u, &sb3 };
    st = InitializeSecurityContextW(&hCliCred, &hCliCtx, targetName, 0x10010u, 0u, 0x10u, &sd2, 0u, &hCliCtx, &sd3, &attrC, &exp);
    if (st != 0 || sb3.cbBuffer != 128u) return false;

    st = AcceptSecurityContext(&hSrvCred, &hSrvCtx, &sd3, 0x10010u, 0x10u, &hSrvCtx, nullptr, &attrS, &exp);
    return (st == 0);
}

struct ApSspiCtx {
    volatile uint32_t cpuId;
    volatile uint32_t ok;
};

static uint32_t ApSspiWorkerProc(void* arg) noexcept {
    auto* c = static_cast<ApSspiCtx*>(arg);
    c->cpuId = GetCurrentProcessorNumber();
    Win64SecHandle hCC{}, hSC{}, hCX{}, hSX{};
    bool hsOk = DoSspiHandshake(L"Negotiate", L"MICA/ap-worker.local", hCC, hSC, hCX, hSX);
    bool cryptoOk = false;
    if (hsOk) {
        static constexpr char kOrig[] = "AP-Core-SSPI-Negotiate-AES256GCM!";
        uint8_t data[33]{};
        memcpy(data, kOrig, sizeof(data));
        uint8_t tok[32]{};
        Win64SecBuffer bufs[2] = { { sizeof(data), 1u, data }, { sizeof(tok), 2u, tok } };
        Win64SecBufferDesc desc{ 0u, 2u, bufs };
        uint32_t qop = 0u;
        int32_t e = EncryptMessage(&hCX, 0u, &desc, 7u);
        bool diff = !MemEq(data, kOrig, sizeof(data));
        int32_t d = (e == 0) ? DecryptMessage(&hSX, &desc, 7u, &qop) : -1;
        cryptoOk = (e == 0 && diff && d == 0 && MemEq(data, kOrig, sizeof(data)));
    }
    DeleteSecurityContext(&hCX);
    DeleteSecurityContext(&hSX);
    FreeCredentialsHandle(&hCC);
    FreeCredentialsHandle(&hSC);
    c->ok = (hsOk && cryptoOk) ? 1u : 0u;
    return 0u;
}

} // namespace

void mainCRTStartup() noexcept {
    const wchar_t* cmdW = GetCommandLineW();
    void* hOut = GetStdHandle(0xFFFFFFF5u);

    // Child leak mode: acquire 1 Cred + 1 Ctx handle and exit WITHOUT freeing -> proves 4-point auto-reclaim!
    if (WContains(cmdW, L"/sspi-leak")) {
        Win64SecHandle hCred{}, hCtx{};
        uint64_t exp = 0ULL;
        uint32_t attr = 0u;
        uint8_t tok[256]{};
        Win64SecBuffer sb{ sizeof(tok), 2u, tok };
        Win64SecBufferDesc sd{ 0u, 1u, &sb };
        int32_t s1 = AcquireCredentialsHandleW(nullptr, L"NTLM", 2u, nullptr, nullptr, nullptr, nullptr, &hCred, &exp);
        int32_t s2 = (s1 == 0) ? InitializeSecurityContextW(&hCred, nullptr, L"MICA/leak", 0x10010u, 0u, 0x10u, nullptr, 0u, &hCtx, &sd, &attr, &exp) : -1;
        ExitProcess((s1 == 0 && static_cast<uint32_t>(s2) == micant::abi::MICA_SEC_I_CONTINUE_NEEDED) ? 0x7Bu : 0xEEu);
    }

    AppStr("\r\n=== [MILESTONE 73] Sovereign oleaut32.dll + secur32.dll (Ring-0 SSPI) + 216-WDK Suite ===\r\n");
    Flush(hOut);

    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign oleaut32.dll BSTR / VARIANT / OLE Automation DATE
    // ------------------------------------------------------------------------
    {
        wchar_t* b = SysAllocString(L"MicaNT73");
        uint32_t prefixBytes = b ? reinterpret_cast<const uint32_t*>(b)[-1] : 0u;
        bool bstrOk = (b != nullptr && prefixBytes == 16u && SysStringLen(b) == 8u && SysStringByteLen(b) == 16u);
        if (bstrOk) {
            bstrOk = (SysReAllocString(&b, L"UpdatedOLE!") != 0 && SysStringLen(b) == 11u && WStrEq(b, L"UpdatedOLE!"));
        }
        // Embedded-NUL BSTR proof
        static constexpr wchar_t kEmbed[5] = { L'A', L'B', 0, L'C', L'D' };
        wchar_t* bEmb = SysAllocStringLen(kEmbed, 5u);
        bool embOk = (bEmb != nullptr && SysStringLen(bEmb) == 5u && SysStringByteLen(bEmb) == 10u && bEmb[3] == L'C');
        SysFreeString(bEmb);
        SysFreeString(b);

        // VARIANT conversions: I4 -> BSTR -> R8 -> BOOL + VariantCopyInd(VT_BYREF)
        Win64Variant v1{}, v2{}, v3{}, v4{}, vRef{}, vInd{};
        VariantInit(&v1); VariantInit(&v2); VariantInit(&v3); VariantInit(&v4); VariantInit(&vRef); VariantInit(&vInd);
        v1.vt = 3u /*VT_I4*/; v1.lVal = -42073;
        int32_t hr1 = VariantChangeType(&v2, &v1, 0u, 8u /*VT_BSTR*/);
        int32_t hr2 = VariantChangeType(&v3, &v2, 0u, 5u /*VT_R8*/);
        int32_t hr3 = VariantChangeType(&v4, &v3, 0u, 11u /*VT_BOOL*/);
        int32_t byrefVal = 98765;
        vRef.vt = 0x4003u /*VT_BYREF|VT_I4*/; vRef.byref = &byrefVal;
        int32_t hrInd = VariantCopyInd(&vInd, &vRef);
        int32_t parsedI4 = 0;
        int32_t hrParse = VarI4FromStr(L"133773", 0x0409u, 0u, &parsedI4);
        wchar_t* fmtR8 = nullptr;
        int32_t hrFmt = VarBstrFromR8(12.5, 0x0409u, 0u, &fmtR8);
        bool varOk = (hr1 == 0 && v2.vt == 8u && v2.bstrVal && WStrEq(v2.bstrVal, L"-42073") &&
                      hr2 == 0 && v3.vt == 5u && v3.dblVal < -42072.5 && v3.dblVal > -42073.5 &&
                      hr3 == 0 && v4.vt == 11u && v4.boolVal == -1 &&
                      hrInd == 0 && vInd.vt == 3u && vInd.lVal == 98765 &&
                      hrParse == 0 && parsedI4 == 133773 &&
                      hrFmt == 0 && fmtR8 != nullptr && WStrEq(fmtR8, L"12.5"));
        SysFreeString(fmtR8);
        VariantClear(&v1); VariantClear(&v2); VariantClear(&v3); VariantClear(&v4); VariantClear(&vInd);

        // OLE DATE round-trip (2026-12-21 12:30:00)
        Win64SystemTime stIn{ 2026u, 12u, 0u, 21u, 12u, 30u, 0u, 0u };
        Win64SystemTime stOut{};
        double vt = 0.0;
        bool dateOk = (SystemTimeToVariantTime(&stIn, &vt) != 0 && vt > 46376.0 && vt < 46378.0 &&
                       VariantTimeToSystemTime(vt, &stOut) != 0 &&
                       stOut.wYear == 2026u && stOut.wMonth == 12u && stOut.wDay == 21u &&
                       stOut.wHour == 12u && stOut.wMinute == 30u && stOut.wSecond == 0u);

        bool ok = bstrOk && embOk && varOk && dateOk;
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign oleaut32.dll BSTR/VARIANT/Date (bstr=");
        AppDec(bstrOk && embOk ? 1u : 0u); AppStr(" var="); AppDec(varOk ? 1u : 0u);
        AppStr(" date="); AppDec(dateOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign oleaut32.dll Multi-Dim SAFEARRAY & Vector/BSTR
    // ------------------------------------------------------------------------
    {
        Win64SafeArrayBound b2[2] = { { 3u, -1 }, { 4u, 10 } }; // [-1..1] x [10..13]
        Win64SafeArray* sa = SafeArrayCreate(3u /*VT_I4*/, 2u, b2);
        uint16_t qvt = 0u;
        int32_t lb1 = 0, ub1 = 0, lb2 = 0, ub2 = 0;
        bool metaOk = (sa != nullptr && SafeArrayGetDim(sa) == 2u &&
                       SafeArrayGetVartype(sa, &qvt) == 0 && qvt == 3u &&
                       SafeArrayGetLBound(sa, 1u, &lb1) == 0 && lb1 == -1 &&
                       SafeArrayGetUBound(sa, 1u, &ub1) == 0 && ub1 == 1 &&
                       SafeArrayGetLBound(sa, 2u, &lb2) == 0 && lb2 == 10 &&
                       SafeArrayGetUBound(sa, 2u, &ub2) == 0 && ub2 == 13);
        bool rwOk = metaOk;
        for (int32_t i = -1; rwOk && i <= 1; ++i) {
            for (int32_t j = 10; rwOk && j <= 13; ++j) {
                int32_t idx[2] = { i, j };
                int32_t val = (i + 5) * 100 + j;
                if (SafeArrayPutElement(sa, idx, &val) != 0) rwOk = false;
            }
        }
        Win64SafeArray* saCopy = nullptr;
        bool copyOk = rwOk && (SafeArrayCopy(sa, &saCopy) == 0 && saCopy != nullptr);
        int32_t chkIdx[2] = { 1, 13 };
        int32_t chkVal = 0, mutVal = 999999;
        if (copyOk) {
            // Mutate original and verify copy retains original value 613!
            SafeArrayPutElement(sa, chkIdx, &mutVal);
            copyOk = (SafeArrayGetElement(saCopy, chkIdx, &chkVal) == 0 && chkVal == 613);
        }
        // Lock guard check: destroy while locked must return DISP_E_ARRAYISLOCKED (0x8002000D)
        bool lockOk = false;
        if (sa) {
            SafeArrayLock(sa);
            int32_t lockedSt = SafeArrayDestroy(sa);
            SafeArrayUnlock(sa);
            int32_t unlockedSt = SafeArrayDestroy(sa);
            lockOk = (static_cast<uint32_t>(lockedSt) == 0x8002000Du && unlockedSt == 0);
        }
        if (saCopy) SafeArrayDestroy(saCopy);

        // VectorFromBstr <-> BstrFromVector round-trip
        wchar_t* srcB = SysAllocString(L"SafeVec73");
        Win64SafeArray* vec = nullptr;
        wchar_t* outB = nullptr;
        bool vecOk = (VectorFromBstr(srcB, &vec) == 0 && vec != nullptr &&
                      BstrFromVector(vec, &outB) == 0 && outB != nullptr && WStrEq(outB, L"SafeVec73"));
        SysFreeString(srcB);
        SysFreeString(outB);
        if (vec) SafeArrayDestroy(vec);

        bool ok = metaOk && rwOk && copyOk && lockOk && vecOk;
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign oleaut32.dll Multi-Dim SAFEARRAY (meta=");
        AppDec(metaOk ? 1u : 0u); AppStr(" copy="); AppDec(copyOk ? 1u : 0u);
        AppStr(" lock="); AppDec(lockOk ? 1u : 0u); AppStr(" vec="); AppDec(vecOk ? 1u : 0u);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign secur32.dll NTLM SSPI Handshake, HMAC-SHA256 & LSA
    // ------------------------------------------------------------------------
    {
        uint32_t nPkgW = 0u, nPkgA = 0u;
        Win64SecPkgInfoW* pkgsW = nullptr;
        Win64SecPkgInfoA* pkgsA = nullptr;
        Win64SecPkgInfoW* ntlmInfo = nullptr;
        bool enumOk = (EnumerateSecurityPackagesW(&nPkgW, &pkgsW) == 0 && nPkgW == 3u && pkgsW != nullptr &&
                       EnumerateSecurityPackagesA(&nPkgA, &pkgsA) == 0 && nPkgA == 3u && pkgsA != nullptr &&
                       QuerySecurityPackageInfoW(L"NTLM", &ntlmInfo) == 0 && ntlmInfo != nullptr && ntlmInfo->wRPCID == 10u);
        if (pkgsW) FreeContextBuffer(pkgsW);
        if (pkgsA) FreeContextBuffer(pkgsA);
        if (ntlmInfo) FreeContextBuffer(ntlmInfo);

        // GetUserNameExW sizing (ERROR_MORE_DATA) + NameSamCompatible + NameUserPrincipal
        uint32_t smallSz = 2u;
        wchar_t uBuf[96]{};
        uint8_t smallRet = GetUserNameExW(2u, uBuf, &smallSz);
        uint32_t errSmall = GetLastError();
        uint32_t bigSz = 96u;
        uint8_t samRet = GetUserNameExW(2u /*NameSamCompatible*/, uBuf, &bigSz);
        bool userOk = (smallRet == 0u && errSmall == 234u && smallSz > 2u && samRet == 1u && bigSz > 0u && WContains(uBuf, L"\\"));

        // LsaConnectUntrusted + LsaLookupAuthenticationPackage + LsaDeregisterLogonProcess
        void* hLsa = nullptr;
        char lsaPkgStr[] = "NTLM";
        Win64LsaString lsaStr{ 4u, 5u, 0u, lsaPkgStr };
        uint32_t lsaPkgId = 0u;
        bool lsaOk = (LsaConnectUntrusted(&hLsa) == 0 && hLsa != nullptr &&
                      LsaLookupAuthenticationPackage(hLsa, &lsaStr, &lsaPkgId) == 0 &&
                      lsaPkgId == micant::abi::MICA_SSPI_PKG_NTLM &&
                      LsaDeregisterLogonProcess(hLsa) == 0);

        // Full 3-leg NTLM Handshake + Matching Session Keys + MakeSignature/VerifySignature + Tamper Reject + NTLM AEAD
        Win64SecHandle hCC{}, hSC{}, hCX{}, hSX{};
        bool hsOk = DoSspiHandshake(L"NTLM", L"MICA/ntlm-srv.local", hCC, hSC, hCX, hSX);
        bool attrOk = false, sigOk = false, aeadOk = false;
        if (hsOk) {
            Win64SecPkgContextSizes sz{};
            Win64SecPkgContextNamesW nm{};
            Win64SecPkgContextSessionKey skC{}, skS{};
            attrOk = (QueryContextAttributesW(&hCX, micant::abi::MICA_SECPKG_ATTR_SIZES, &sz) == 0 && sz.cbMaxSignature == 32u &&
                      QueryContextAttributesW(&hSX, micant::abi::MICA_SECPKG_ATTR_NAMES, &nm) == 0 && nm.sUserName != nullptr &&
                      QueryContextAttributesW(&hCX, micant::abi::MICA_SECPKG_ATTR_SESSION_KEY, &skC) == 0 &&
                      QueryContextAttributesW(&hSX, micant::abi::MICA_SECPKG_ATTR_SESSION_KEY, &skS) == 0 &&
                      skC.SessionKeyLength == 32u && skS.SessionKeyLength == 32u &&
                      MemEq(skC.SessionKey, skS.SessionKey, 32u));
            if (nm.sUserName) FreeContextBuffer(nm.sUserName);
            if (skC.SessionKey) FreeContextBuffer(skC.SessionKey);
            if (skS.SessionKey) FreeContextBuffer(skS.SessionKey);

            // MakeSignature -> VerifySignature -> 1-bit tamper -> SEC_E_MESSAGE_ALTERED
            static constexpr char kMsg[] = "MicaNT-Ring0-NTLM-HMAC-SHA256-Payload!";
            uint8_t data[38]{}; memcpy(data, kMsg, sizeof(data));
            uint8_t sig[32]{};
            Win64SecBuffer sBufs[2] = { { sizeof(data), 1u, data }, { sizeof(sig), 2u, sig } };
            Win64SecBufferDesc sDesc{ 0u, 2u, sBufs };
            uint32_t qop = 0u;
            int32_t stMake = MakeSignature(&hCX, 0u, &sDesc, 1u);
            int32_t stVer  = (stMake == 0) ? VerifySignature(&hSX, &sDesc, 1u, &qop) : -1;
            data[10] ^= 0x80u;
            int32_t stBad  = VerifySignature(&hSX, &sDesc, 1u, &qop);
            data[10] ^= 0x80u;
            sigOk = (stMake == 0 && stVer == 0 && static_cast<uint32_t>(stBad) == micant::abi::MICA_SEC_E_MESSAGE_ALTERED);

            // NTLM Single-Token EncryptMessage / DecryptMessage
            uint8_t tok[32]{};
            Win64SecBuffer eBufs[2] = { { sizeof(data), 1u, data }, { sizeof(tok), 2u, tok } };
            Win64SecBufferDesc eDesc{ 0u, 2u, eBufs };
            int32_t stEnc = EncryptMessage(&hCX, 0u, &eDesc, 2u);
            bool cipherDiff = !MemEq(data, kMsg, sizeof(data));
            int32_t stDec = (stEnc == 0) ? DecryptMessage(&hSX, &eDesc, 2u, &qop) : -1;
            aeadOk = (stEnc == 0 && cipherDiff && stDec == 0 && MemEq(data, kMsg, sizeof(data)));
        }
        DeleteSecurityContext(&hCX);
        DeleteSecurityContext(&hSX);
        FreeCredentialsHandle(&hCC);
        FreeCredentialsHandle(&hSC);

        bool ok = enumOk && userOk && lsaOk && hsOk && attrOk && sigOk && aeadOk;
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign secur32.dll NTLM SSPI & HMAC (pkgs=");
        AppDec(nPkgW); AppStr(" hs="); AppDec(hsOk ? 1u : 0u);
        AppStr(" attr="); AppDec(attrOk ? 1u : 0u); AppStr(" sig="); AppDec(sigOk ? 1u : 0u);
        AppStr(" aead="); AppDec(aeadOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign secur32.dll Schannel Stream AES-256-GCM AEAD
    // ------------------------------------------------------------------------
    {
        Win64SecHandle hCC{}, hSC{}, hCX{}, hSX{};
        bool hsOk = DoSspiHandshake(L"Schannel", L"tls13.micant.local", hCC, hSC, hCX, hSX);
        bool streamOk = false, tamperOk = false, decOk = false;
        if (hsOk) {
            Win64SecPkgContextStreamSizes ss{};
            streamOk = (QueryContextAttributesW(&hCX, micant::abi::MICA_SECPKG_ATTR_STREAM_SIZES, &ss) == 0 &&
                        ss.cbHeader == 16u && ss.cbTrailer == 16u && ss.cbMaximumMessage >= 16384u);

            static constexpr char kTlsMsg[] = "GET /sovereign HTTP/1.1\r\nHost: micant.local\r\n\r\n";
            uint8_t hdr[16]{}, trl[16]{};
            uint8_t body[47]{}; memcpy(body, kTlsMsg, sizeof(body));
            Win64SecBuffer bufs[3] = {
                { sizeof(hdr),  7u /*SECBUFFER_STREAM_HEADER*/,  hdr  },
                { sizeof(body), 1u /*SECBUFFER_DATA*/,           body },
                { sizeof(trl),  6u /*SECBUFFER_STREAM_TRAILER*/, trl  },
            };
            Win64SecBufferDesc desc{ 0u, 3u, bufs };
            uint32_t qop = 0u;
            int32_t stEnc = EncryptMessage(&hCX, 0u, &desc, 1u);
            bool cipherDiff = !MemEq(body, kTlsMsg, sizeof(body));

            // Flip 1 bit in GCM tag trailer -> must reject with SEC_E_MESSAGE_ALTERED!
            trl[7] ^= 0x01u;
            int32_t stTamper = DecryptMessage(&hSX, &desc, 1u, &qop);
            trl[7] ^= 0x01u;
            tamperOk = (stEnc == 0 && cipherDiff && static_cast<uint32_t>(stTamper) == micant::abi::MICA_SEC_E_MESSAGE_ALTERED);

            // Authentic decrypt -> bit-exact recovery!
            int32_t stDec = DecryptMessage(&hSX, &desc, 1u, &qop);
            decOk = (stDec == 0 && MemEq(body, kTlsMsg, sizeof(body)));
        }
        DeleteSecurityContext(&hCX);
        DeleteSecurityContext(&hSX);
        FreeCredentialsHandle(&hCC);
        FreeCredentialsHandle(&hSC);

        bool ok = hsOk && streamOk && tamperOk && decOk;
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign secur32.dll Schannel AES-256-GCM (hs=");
        AppDec(hsOk ? 1u : 0u); AppStr(" stream="); AppDec(streamOk ? 1u : 0u);
        AppStr(" tamperReject="); AppDec(tamperOk ? 1u : 0u); AppStr(" dec="); AppDec(decOk ? 1u : 0u);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 5: AP-Core SSPI & Process-Exit Zero-Leak Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        ApSspiCtx apCtx{ 0u, 0u };
        uint32_t tid = 0u;
        void* hTh = CreateThread(nullptr, 0u, &ApSspiWorkerProc, &apCtx, 0u, &tid);
        if (hTh) { WaitForSingleObject(hTh, 10000u); CloseHandle(hTh); }

        micant::abi::MicaSspiOle73Telemetry tBefore{}, tAfter{};
        QuerySspiOle73TelemetryMica(&tBefore);

        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        wchar_t leakCmd[] = L"C:\\Windows\\System32\\win32_sspi_ole73_test.exe /sspi-leak";
        uint32_t leakCode = 0u;
        if (CreateProcessW(L"C:\\Windows\\System32\\win32_sspi_ole73_test.exe", leakCmd,
                           nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &leakCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        QuerySspiOle73TelemetryMica(&tAfter);

        uint32_t reclaimedDelta = (tAfter.handlesAutoReclaimed >= tBefore.handlesAutoReclaimed)
            ? (tAfter.handlesAutoReclaimed - tBefore.handlesAutoReclaimed) : 0u;
        bool ok = (apCtx.ok == 1u && apCtx.cpuId != 0u && leakCode == 0x7Bu &&
                   reclaimedDelta >= 2u && tAfter.credHandlesActive == 0u && tAfter.ctxHandlesActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: AP-Core SSPI & Auto-Reclaim (apCpu=");
        AppDec(apCtx.cpuId); AppStr(" leakExit="); AppHex(leakCode, 2u);
        AppStr(" reclaimed=+"); AppDec(reclaimedDelta);
        AppStr(" active="); AppDec(tAfter.credHandlesActive); AppStr("/"); AppDec(tAfter.ctxHandlesActive);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 6: Unmodified Retail C++23 OLE/SSPI App (unmod_ole_sspi_cxx23.exe)
    // ------------------------------------------------------------------------
    {
        void* hRd = nullptr; void* hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        char capBuf[1024]{};
        uint32_t totalRead = 0u;
        uint32_t exitCode = 0u;
        if (CreatePipe(&hRd, &hWr, &sa, 4096u) != 0) {
            StartupInfoW si{}; si.cb = sizeof(si);
            si.dwFlags = 0x100u; // STARTF_USESTDHANDLES
            si.hStdOutput = hWr; si.hStdError = hWr;
            ProcessInfo pi{};
            wchar_t appCmd[] = L"C:\\Windows\\System32\\unmod_ole_sspi_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_ole_sspi_cxx23.exe", appCmd,
                               nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi) != 0) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                GetExitCodeProcess(pi.hProcess, &exitCode);
                uint32_t nr = 0u;
                while (totalRead + 1u < sizeof(capBuf) &&
                       ReadFile(hRd, capBuf + totalRead, static_cast<uint32_t>(sizeof(capBuf) - 1u - totalRead), &nr, nullptr) != 0 &&
                       nr > 0u) {
                    totalRead += nr;
                }
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            if (hWr) CloseHandle(hWr);
            CloseHandle(hRd);
        }
        bool ok = (exitCode == 0x73u && ContainsStr(capBuf, totalRead, "[UNMOD_OLE_SSPI_CXX23] PASS"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 OLE/SSPI App (exit=");
        AppHex(exitCode, 2u); AppStr(" stdoutBytes="); AppDec(totalRead); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 216-Export WDK Audit (micadiag.sys IOCTL 0x002200EC)
    //         + Live Ring-3 advapi32.dll Registry Readback of Ring-0 ZwSetValueKey!
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaSspiOle73WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) io.deviceName[i] = kDev[i];
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_SSPIOLE73_WDK_AUDIT;
        io.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        io.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&io);

        // Live Ring-3 advapi32.dll RegOpenKeyExW / RegQueryValueExW readback of HKLM\SYSTEM\MicaNT\Wdk73\DiagVal!
        void* hKey = nullptr;
        uint32_t rType = 0u, rVal = 0u, rLen = sizeof(rVal);
        bool r3RegOk = false;
        if (RegOpenKeyExW(reinterpret_cast<void*>(0x80000002ULL /*HKLM*/),
                          L"SYSTEM\\MicaNT\\Wdk73", 0u, 0x20019u, &hKey) == 0 && hKey != nullptr) {
            if (RegQueryValueExW(hKey, L"DiagVal", nullptr, &rType, reinterpret_cast<uint8_t*>(&rVal), &rLen) == 0 &&
                rType == 4u && rLen == 4u && rVal == 0x73737373u) {
                r3RegOk = true;
            }
            RegCloseKey(hKey);
        }

        bool ok = (ioOk != 0 && rep.magic == micant::abi::MICA_SSPI_OLE73_MAGIC &&
                   rep.exportsTested == 8u && rep.zwCreateKeyOk == 1u &&
                   rep.zwSetQueryOk == 1u && rep.zwOpenKeyOk == 1u &&
                   rep.zwQueryValue == 0x73737373u && rep.ansiToUniOk == 1u &&
                   rep.uniToAnsiOk == 1u && rep.freeAnsiOk == 1u &&
                   rep.wdkTotalExports >= 216u && r3RegOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 216-Export WDK Audit (exports=");
        AppDec(rep.wdkTotalExports); AppStr(" zwVal="); AppHex(rep.zwQueryValue, 8u);
        AppStr(" r3RegRead="); AppDec(r3RegOk ? 1u : 0u);
        AppStr(" ansiUni="); AppDec(rep.ansiToUniOk && rep.uniToAnsiOk && rep.freeAnsiOk ? 1u : 0u);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M73 Telemetry Snapshot (SSN 0x104)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaSspiOle73Telemetry tel{};
        int32_t tOk = QuerySspiOle73TelemetryMica(&tel);
        bool ok = (tOk != 0 && tel.magic == micant::abi::MICA_SSPI_OLE73_MAGIC &&
                   tel.credHandlesActive == 0u && tel.ctxHandlesActive == 0u &&
                   tel.handshakesCompleted >= 4u && tel.messagesSigned >= 2u &&
                   tel.messagesVerified >= 2u && tel.messagesEncrypted >= 4u &&
                   tel.messagesDecrypted >= 4u && tel.tamperRejects >= 3u &&
                   tel.handlesAutoReclaimed >= 2u && tel.apSspiCalls >= 1u &&
                   tel.wdkRegStrCalls >= 8u && tel.wdkExportCount >= 216u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M73 Telemetry (credAct=");
        AppDec(tel.credHandlesActive); AppStr(" ctxAct="); AppDec(tel.ctxHandlesActive);
        AppStr(" hs="); AppDec(tel.handshakesCompleted); AppStr(" enc="); AppDec(tel.messagesEncrypted);
        AppStr(" tamper="); AppDec(tel.tamperRejects); AppStr(" recl="); AppDec(tel.handlesAutoReclaimed);
        AppStr(" ap="); AppDec(tel.apSspiCalls); AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(")\r\n");
        Flush(hOut);
    }

    AppStr("=== [MILESTONE 73] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    Flush(hOut);
    ExitProcess(passed == 8u ? 0u : 1u);
}

} // extern "C"
