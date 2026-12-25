/**
 * @file win32_m87_test.cpp
 * @brief Milestone 87 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        Landmark 62 Sovereign Known System32 DLLs:
 *          - propsys.dll  (59th): PROPERTYKEY format/parse + IPropertyStore COM vtable
 *          - wer.dll      (60th): Windows Error Reporting lifecycle + kernel32 WerRegisterMemoryBlock
 *          - cryptnet.dll (61st): CryptoAPI URL retrieval, ASN.1 DER cache hit/flush & cancel hooks
 *          - oleacc.dll   (62nd): MSAA Role/State text + 28-slot IAccessible COM vtable
 *        Unmodified Retail C++23 4-DLL Utility (Exit=0x87),
 *        4-Core AP Concurrency & Triple 0x92/0x94/0x96 Exit Auto-Reclaim,
 *        Landmark 328-Export Unique WDK Audit (micadiag.sys 324 IAT, IOCTL 0x00220124),
 *        and Zero-Leak M87 Ring-0 Telemetry (62 Known DLLs, 77 API-Sets, 328 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp"

extern "C" {

static constexpr uint32_t STD_OUT_H      = static_cast<uint32_t>(-11);
static constexpr uint32_t STARTF_STDHAND = 0x00000100u;
static constexpr uint32_t WAIT_INF       = 0xFFFFFFFFu;

struct SecurityAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb; uint32_t pad0; wchar_t* lpReserved; wchar_t* lpDesktop; wchar_t* lpTitle;
    uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize;
    uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute; uint32_t dwFlags;
    uint16_t wShowWindow; uint16_t cbReserved2; uint32_t pad1; uint8_t* lpReserved2;
    void* hStdInput; void* hStdOutput; void* hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct TestGuid { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; };
struct TestPropKey { TestGuid fmtid; uint32_t pid; };
struct TestPropVar { uint16_t vt; uint16_t r1, r2, r3; union { uint32_t ulVal; wchar_t* pwszVal; uint64_t u64; }; uint64_t extra; };
struct TestBlob { uint32_t cbData; uint32_t pad0; uint8_t* pbData; };
struct TestVariant { uint16_t vt; uint16_t r1, r2, r3; uint64_t val1; uint64_t val2; };

struct TestPropStoreVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
    int32_t  (*GetCount)(void*, uint32_t*) noexcept;
    int32_t  (*GetAt)(void*, uint32_t, TestPropKey*) noexcept;
    int32_t  (*GetValue)(void*, const TestPropKey*, TestPropVar*) noexcept;
    int32_t  (*SetValue)(void*, const TestPropKey*, const TestPropVar*) noexcept;
    int32_t  (*Commit)(void*) noexcept;
};
struct TestPropStore { const TestPropStoreVtbl* lpVtbl; };

struct TestAccVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
    int32_t  (*GetTypeInfoCount)(void*, uint32_t*) noexcept;
    int32_t  (*GetTypeInfo)(void*, uint32_t, uint32_t, void**) noexcept;
    int32_t  (*GetIDsOfNames)(void*, const void*, wchar_t**, uint32_t, uint32_t, int32_t*) noexcept;
    int32_t  (*Invoke)(void*, int32_t, const void*, uint32_t, uint16_t, void*, void*, void*, uint32_t*) noexcept;
    int32_t  (*get_accParent)(void*, void**) noexcept;
    int32_t  (*get_accChildCount)(void*, int32_t*) noexcept;
    int32_t  (*get_accChild)(void*, const TestVariant*, void**) noexcept;
    int32_t  (*get_accName)(void*, const TestVariant*, wchar_t**) noexcept;
    int32_t  (*get_accValue)(void*, const TestVariant*, wchar_t**) noexcept;
    int32_t  (*get_accDescription)(void*, const TestVariant*, wchar_t**) noexcept;
    int32_t  (*get_accRole)(void*, const TestVariant*, TestVariant*) noexcept;
    int32_t  (*get_accState)(void*, const TestVariant*, TestVariant*) noexcept;
    int32_t  (*get_accHelp)(void*, const TestVariant*, wchar_t**) noexcept;
    int32_t  (*get_accHelpTopic)(void*, wchar_t**, const TestVariant*, int32_t*) noexcept;
    int32_t  (*get_accKeyboardShortcut)(void*, const TestVariant*, wchar_t**) noexcept;
    int32_t  (*get_accFocus)(void*, TestVariant*) noexcept;
    int32_t  (*get_accSelection)(void*, TestVariant*) noexcept;
    int32_t  (*get_accDefaultAction)(void*, const TestVariant*, wchar_t**) noexcept;
    int32_t  (*accSelect)(void*, int32_t, const TestVariant*) noexcept;
    int32_t  (*accLocation)(void*, int32_t*, int32_t*, int32_t*, int32_t*, const TestVariant*) noexcept;
    int32_t  (*accNavigate)(void*, int32_t, const TestVariant*, TestVariant*) noexcept;
    int32_t  (*accHitTest)(void*, int32_t, int32_t, TestVariant*) noexcept;
    int32_t  (*accDoDefaultAction)(void*, const TestVariant*) noexcept;
    int32_t  (*put_accName)(void*, const TestVariant*, wchar_t*) noexcept;
    int32_t  (*put_accValue)(void*, const TestVariant*, wchar_t*) noexcept;
};
struct TestAcc { const TestAccVtbl* lpVtbl; };

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll imports
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecurityAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inherit,
    uint32_t flags, void* env, const wchar_t* cwd, StartupInfoW* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryM87TelemetryMica(micant::abi::MicaM87Telemetry* outTel) noexcept;
__declspec(dllimport) int32_t  WerRegisterMemoryBlock(void* addr, uint32_t sz) noexcept;
__declspec(dllimport) int32_t  WerUnregisterMemoryBlock(void* addr) noexcept;

// oleaut32.dll
__declspec(dllimport) void     SysFreeString(wchar_t* bstr) noexcept;

// Sovereign propsys.dll (59th Known DLL)
__declspec(dllimport) int32_t  PSCreateMemoryPropertyStore(const void* riid, void** ppv) noexcept;
__declspec(dllimport) int32_t  PSStringFromPropertyKey(const TestPropKey* pkey, wchar_t* psz, uint32_t cch) noexcept;
__declspec(dllimport) int32_t  PSPropertyKeyFromString(const wchar_t* psz, TestPropKey* pkey) noexcept;
__declspec(dllimport) int32_t  PropVariantClear(TestPropVar* pv) noexcept;

// Sovereign wer.dll (60th Known DLL)
__declspec(dllimport) int32_t  WerReportCreate(const wchar_t* evt, uint32_t rt, const void* info, void** h) noexcept;
__declspec(dllimport) int32_t  WerReportSetParameter(void* h, uint32_t id, const wchar_t* nm, const wchar_t* val) noexcept;
__declspec(dllimport) int32_t  WerReportAddDump(void* h, void* hp, void* ht, uint32_t dt, void* ex, void* opt, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  WerReportSubmit(void* h, uint32_t con, uint32_t fl, uint32_t* res) noexcept;
__declspec(dllimport) int32_t  WerReportCloseHandle(void* h) noexcept;

// Sovereign cryptnet.dll (61st Known DLL)
__declspec(dllimport) int32_t  CryptRetrieveObjectByUrlW(const wchar_t* url, const char* oid, uint32_t fl, uint32_t to, void** ppv, void* a, void* c, void* v, void* aux) noexcept;
__declspec(dllimport) int32_t  CryptFlushTimeValidObject(const char* oid, void* para, void* iss, uint32_t fl, void* res) noexcept;
__declspec(dllimport) int32_t  CryptInstallCancelRetrieval(void* fn, const void* arg, uint32_t fl, void* res) noexcept;
__declspec(dllimport) int32_t  CryptUninstallCancelRetrieval(uint32_t fl, void* res) noexcept;

// Sovereign oleacc.dll (62nd Known DLL)
__declspec(dllimport) int32_t  CreateStdAccessibleObject(void* hwnd, int32_t idObj, const void* riid, void** ppv) noexcept;
__declspec(dllimport) uint32_t GetRoleTextW(uint32_t role, wchar_t* buf, uint32_t cch) noexcept;
__declspec(dllimport) uint32_t GetStateTextW(uint32_t st, wchar_t* buf, uint32_t cch) noexcept;
__declspec(dllimport) intptr_t LresultFromObject(const void* riid, uintptr_t wp, void* pAcc) noexcept;
__declspec(dllimport) int32_t  ObjectFromLresult(intptr_t lr, const void* riid, uintptr_t wp, void** ppv) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

namespace {

static void*  g_hOut = nullptr;
static char   g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void FlushLine() noexcept {
    if (g_hOut && g_lineLen > 0u) {
        uint32_t wr = 0u;
        (void)WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
        g_lineLen = 0u;
    }
}
static void AppCh(char c) noexcept {
    if (g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = c;
    if (c == '\n') FlushLine();
}
static void AppStr(const char* s) noexcept {
    if (!s) return;
    while (*s) AppCh(*s++);
}
static void AppDec(uint64_t v) noexcept {
    char tmp[24]{};
    int n = 0;
    if (v == 0u) { AppCh('0'); return; }
    while (v > 0u && n < 23) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
    while (n > 0) AppCh(tmp[--n]);
}
static void AppHex32(uint32_t v) noexcept {
    static constexpr char kH[] = "0123456789ABCDEF";
    for (int s = 28; s >= 0; s -= 4) AppCh(kH[(v >> s) & 0xFu]);
}
static bool ContainsAscii(const char* hay, uint32_t hayLen, const char* needle) noexcept {
    uint32_t nLen = 0u;
    while (needle[nLen]) ++nLen;
    if (nLen == 0u || nLen > hayLen) return false;
    for (uint32_t i = 0u; i + nLen <= hayLen; ++i) {
        bool eq = true;
        for (uint32_t j = 0u; j < nLen; ++j) if (hay[i + j] != needle[j]) { eq = false; break; }
        if (eq) return true;
    }
    return false;
}
static bool ContainsWide(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}
static bool RunChildCapture(
    const wchar_t* appPath, wchar_t* cmdLine, uint32_t* outExit,
    char* outBuf, uint32_t outCap, uint32_t* outLen
) noexcept {
    *outExit = 0xFFFFFFFFu;
    *outLen = 0u;
    void* hRd = nullptr; void* hWr = nullptr;
    SecurityAttr sa{ sizeof(SecurityAttr), nullptr, 1 };
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb         = sizeof(si);
    si.dwFlags    = STARTF_STDHAND;
    si.hStdOutput = hWr;
    si.hStdError  = hWr;
    ProcessInfo pi{};
    int32_t ok = CreateProcessW(appPath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    (void)CloseHandle(hWr);
    if (!ok) { (void)CloseHandle(hRd); return false; }
    uint32_t tot = 0u;
    while (tot + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hRd, outBuf + tot, outCap - 1u - tot, &got, nullptr) || got == 0u) break;
        tot += got;
    }
    outBuf[tot] = '\0';
    *outLen = tot;
    (void)WaitForSingleObject(pi.hProcess, WAIT_INF);
    (void)GetExitCodeProcess(pi.hProcess, outExit);
    (void)CloseHandle(pi.hThread);
    (void)CloseHandle(pi.hProcess);
    (void)CloseHandle(hRd);
    return true;
}

struct ApWorker87Ctx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApM87Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorker87Ctx*>(param);
    bool good = true;
    static constexpr uint32_t dummyIid = 1u;
    for (uint32_t iter = 0u; iter < 3u && good; ++iter) {
        void* ppsRaw = nullptr;
        if (PSCreateMemoryPropertyStore(&dummyIid, &ppsRaw) != 0 || !ppsRaw) good = false;
        else static_cast<TestPropStore*>(ppsRaw)->lpVtbl->Release(ppsRaw);

        void* hRep = nullptr;
        if (WerReportCreate(L"ApWorker87", 1u, nullptr, &hRep) != 0 || !hRep || WerReportCloseHandle(hRep) != 0) good = false;

        void* pAccRaw = nullptr;
        if (CreateStdAccessibleObject(nullptr, -4, &dummyIid, &pAccRaw) != 0 || !pAccRaw) good = false;
        else static_cast<TestAcc*>(pAccRaw)->lpVtbl->Release(pAccRaw);
    }
    __atomic_store_n(&ctx->ok, good ? 1u : 0u, __ATOMIC_RELEASE);
    return good ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Leak-reclamation child mode: leaks 1 PropertyStore (0x92), 1 WER Report + MemBlk (0x94), and 1 OleAcc (0x96)!
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && ContainsWide(cmdLine, L"/m87-leak")) {
        static constexpr uint32_t dummyIid = 1u;
        void* pps = nullptr;
        (void)PSCreateMemoryPropertyStore(&dummyIid, &pps);
        void* hRep = nullptr;
        (void)WerReportCreate(L"LeakM87", 1u, nullptr, &hRep);
        uint8_t leakBlk[32]{};
        (void)WerRegisterMemoryBlock(leakBlk, sizeof(leakBlk));
        void* pAcc = nullptr;
        (void)CreateStdAccessibleObject(nullptr, -4, &dummyIid, &pAcc);
        ExitProcess(0x87u);
    }

    AppStr("=== [MILESTONE 87] Landmark 62 Known DLLs (propsys/wer/cryptnet/oleacc) + 77 API-Sets + Landmark 328-WDK Suite ===\r\n");
    uint32_t passed = 0u;
    static constexpr uint32_t kIid = 1u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign propsys.dll (59th Known DLL) PropertyKey & IPropertyStore
    // ------------------------------------------------------------------------
    {
        TestPropKey k1{}, k2{}, kAt{};
        int32_t hrP = PSPropertyKeyFromString(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 2", &k1);
        wchar_t fmtBuf[64]{};
        int32_t hrS = PSStringFromPropertyKey(&k1, fmtBuf, 64u);
        (void)PSPropertyKeyFromString(L"{B725F130-47EF-101A-A5F1-02608C9EEBAC} 12", &k2);

        void* ppsRaw = nullptr;
        int32_t hrCr = PSCreateMemoryPropertyStore(&kIid, &ppsRaw);
        uint32_t cnt = 0u;
        bool ok = (hrP == 0 && k1.pid == 2u && hrS == 0 && ContainsWide(fmtBuf, L"F29F85E0") && hrCr == 0 && ppsRaw != nullptr);
        if (ok) {
            auto* pps = static_cast<TestPropStore*>(ppsRaw);
            TestPropVar vStr{}, vNum{}, gStr{}, gNum{};
            wchar_t sval[] = L"SovereignM87";
            vStr.vt = 31u; vStr.pwszVal = sval;
            vNum.vt = 19u; vNum.ulVal = 8762u;
            if (pps->lpVtbl->SetValue(pps, &k1, &vStr) != 0 ||
                pps->lpVtbl->SetValue(pps, &k2, &vNum) != 0 ||
                pps->lpVtbl->Commit(pps) != 0 ||
                pps->lpVtbl->GetCount(pps, &cnt) != 0 || cnt != 2u ||
                pps->lpVtbl->GetAt(pps, 0u, &kAt) != 0 || kAt.pid != 2u ||
                pps->lpVtbl->GetValue(pps, &k1, &gStr) != 0 || gStr.vt != 31u || !gStr.pwszVal || !ContainsWide(gStr.pwszVal, L"SovereignM87") ||
                pps->lpVtbl->GetValue(pps, &k2, &gNum) != 0 || gNum.vt != 19u || gNum.ulVal != 8762u) {
                ok = false;
            }
            (void)PropVariantClear(&gStr);
            pps->lpVtbl->Release(pps);
        }
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign propsys.dll (59th) PropertyKey & IPropertyStore (cnt=");
        AppDec(cnt); AppStr(" pid="); AppDec(kAt.pid); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign wer.dll (60th Known DLL) Error Reporting & MemBlock
    // ------------------------------------------------------------------------
    {
        uint8_t blk[64]{};
        int32_t rMem = WerRegisterMemoryBlock(blk, sizeof(blk));
        void* hRep = nullptr;
        int32_t rCr  = WerReportCreate(L"MicaKernelDiag87", 1u, nullptr, &hRep);
        int32_t rP0  = hRep ? WerReportSetParameter(hRep, 0u, L"Module", L"ntoskrnl.exe") : -1;
        int32_t rDmp = hRep ? WerReportAddDump(hRep, nullptr, nullptr, 1u, nullptr, nullptr, 0u) : -1;
        uint32_t sRes = 0u;
        int32_t rSub = hRep ? WerReportSubmit(hRep, 2u, 0u, &sRes) : -1;
        int32_t rCl  = hRep ? WerReportCloseHandle(hRep) : -1;
        int32_t rUn  = WerUnregisterMemoryBlock(blk);

        bool ok = (rMem == 0 && rCr == 0 && hRep != nullptr && rP0 == 0 &&
                   rDmp == 0 && rSub == 0 && sRes == 2u && rCl == 0 && rUn == 0);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign wer.dll (60th) Report Lifecycle & MemBlock (submit=");
        AppDec(sRes); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign cryptnet.dll (61st Known DLL) URL Retrieval & Cache
    // ------------------------------------------------------------------------
    {
        void* p1 = nullptr; void* p2 = nullptr;
        int32_t g1 = CryptRetrieveObjectByUrlW(L"http://ca.micant.local/mica.crl", reinterpret_cast<const char*>(2), 0u, 2000u, &p1, nullptr, nullptr, nullptr, nullptr);
        int32_t g2 = CryptRetrieveObjectByUrlW(L"http://ca.micant.local/mica.crl", reinterpret_cast<const char*>(2), 0u, 2000u, &p2, nullptr, nullptr, nullptr, nullptr);
        bool match = false;
        uint32_t derLen = 0u;
        if (g1 == 1 && g2 == 1 && p1 && p2) {
            auto* b1 = static_cast<TestBlob*>(p1);
            auto* b2 = static_cast<TestBlob*>(p2);
            derLen = b1->cbData;
            if (b1->cbData == 32u && b2->cbData == 32u && b1->pbData && b2->pbData && b1->pbData[0] == 0x30u) {
                match = true;
                for (uint32_t i = 0u; i < 32u; ++i) if (b1->pbData[i] != b2->pbData[i]) match = false;
            }
        }
        if (p1) (void)HeapFree(GetProcessHeap(), 0u, p1);
        if (p2) (void)HeapFree(GetProcessHeap(), 0u, p2);
        int32_t fl = CryptFlushTimeValidObject(nullptr, nullptr, nullptr, 0u, nullptr);
        int32_t ic = CryptInstallCancelRetrieval(nullptr, nullptr, 0u, nullptr);
        int32_t uc = CryptUninstallCancelRetrieval(0u, nullptr);

        bool ok = (g1 == 1 && g2 == 1 && match && fl == 1 && ic == 1 && uc == 1);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign cryptnet.dll (61st) DER Retrieval & Cache (der=");
        AppDec(derLen); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign oleacc.dll (62nd Known DLL) MSAA IAccessible COM Vtable
    // ------------------------------------------------------------------------
    {
        wchar_t rTxt[64]{}, sTxt[64]{};
        uint32_t rLen = GetRoleTextW(43u, rTxt, 64u);
        uint32_t sLen = GetStateTextW(0x00100000u, sTxt, 64u);
        void* pAccRaw = nullptr;
        int32_t hrCr = CreateStdAccessibleObject(reinterpret_cast<void*>(0x1234ULL), -4, &kIid, &pAccRaw);
        bool ok = (rLen > 0u && ContainsWide(rTxt, L"push button") &&
                   sLen > 0u && ContainsWide(sTxt, L"focusable") &&
                   hrCr == 0 && pAccRaw != nullptr);
        uint32_t roleVal = 0u;
        if (ok) {
            auto* pAcc = static_cast<TestAcc*>(pAccRaw);
            TestVariant selfV{}; selfV.vt = 3u; selfV.val1 = 0u;
            wchar_t newName[] = L"MicaNT Sovereign Button";
            wchar_t* gotName = nullptr;
            TestVariant gotRole{}, gotState{};
            if (pAcc->lpVtbl->put_accName(pAcc, &selfV, newName) != 0 ||
                pAcc->lpVtbl->get_accName(pAcc, &selfV, &gotName) != 0 || !gotName || !ContainsWide(gotName, L"Sovereign Button") ||
                pAcc->lpVtbl->get_accRole(pAcc, &selfV, &gotRole) != 0 || gotRole.val1 != 10u ||
                pAcc->lpVtbl->get_accState(pAcc, &selfV, &gotState) != 0 || gotState.val1 != 0x00100000u) {
                ok = false;
            }
            roleVal = static_cast<uint32_t>(gotRole.val1);
            if (gotName) SysFreeString(gotName);
            intptr_t lr = LresultFromObject(&kIid, 0u, pAcc);
            void* pBack = nullptr;
            if (ObjectFromLresult(lr, &kIid, 0u, &pBack) != 0 || pBack != pAcc) ok = false;
            if (pBack) static_cast<TestAcc*>(pBack)->lpVtbl->Release(pBack);
            pAcc->lpVtbl->Release(pAcc);
        }
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign oleacc.dll (62nd) MSAA 28-Slot IAccessible (role=");
        AppDec(roleVal); AppStr(" rLen="); AppDec(rLen); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 4-DLL Utility (ZERO MicaNT Headers!)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_m87_cxx23.exe";
        uint32_t exitCode = 0u, capLen = 0u;
        char capBuf[512]{};
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_m87_cxx23.exe", cmd, &exitCode, capBuf, sizeof(capBuf), &capLen);
        bool ok = (ran && exitCode == 0x87u && ContainsAscii(capBuf, capLen, "[unmod_m87_cxx23] OK:"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 4-DLL Utility (Exit=0x");
        AppHex32(exitCode); AppStr(" out="); AppDec(capLen); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core Physical AP Concurrency + Triple 0x92/0x94/0x96 Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM87Telemetry tBefore{};
        (void)QueryM87TelemetryMica(&tBefore);

        ApWorker87Ctx wctx[3]{ { 1u, 0u }, { 2u, 0u }, { 3u, 0u } };
        void* hTh[3]{};
        for (int i = 0; i < 3; ++i) {
            hTh[i] = CreateThread(nullptr, 0u, &ApM87Worker, &wctx[i], 0u, nullptr);
        }
        bool workersOk = true;
        for (int i = 0; i < 3; ++i) {
            if (!hTh[i]) { workersOk = false; continue; }
            (void)WaitForSingleObject(hTh[i], WAIT_INF);
            (void)CloseHandle(hTh[i]);
            if (__atomic_load_n(&wctx[i].ok, __ATOMIC_ACQUIRE) != 1u) workersOk = false;
        }

        wchar_t leakCmd[] = L"win32_m87_test.exe /m87-leak";
        uint32_t leakExit = 0u, leakOutLen = 0u;
        char leakOut[128]{};
        bool leakRan = RunChildCapture(L"C:\\Windows\\System32\\win32_m87_test.exe", leakCmd, &leakExit, leakOut, sizeof(leakOut), &leakOutLen);

        micant::abi::MicaM87Telemetry tAfter{};
        (void)QueryM87TelemetryMica(&tAfter);

        bool ok = (workersOk && leakRan && leakExit == 0x87u &&
                   tAfter.apOpsTotal > tBefore.apOpsTotal &&
                   tAfter.propStoresReclaimed >= tBefore.propStoresReclaimed + 1u &&
                   tAfter.werReportsReclaimed >= tBefore.werReportsReclaimed + 1u &&
                   tAfter.oleAccObjsReclaimed >= tBefore.oleAccObjsReclaimed + 1u &&
                   tAfter.propStoresActive == 0u && tAfter.werReportsActive == 0u &&
                   tAfter.werMemBlocksActive == 0u && tAfter.oleAccObjsActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: 4-Core AP Concurrency & Triple 0x92/0x94/0x96 Reclaim (apOps=");
        AppDec(tAfter.apOpsTotal); AppStr(" recProp="); AppDec(tAfter.propStoresReclaimed);
        AppStr(" recWer="); AppDec(tAfter.werReportsReclaimed);
        AppStr(" recAcc="); AppDec(tAfter.oleAccObjsReclaimed); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 328-Export Unique WDK Audit (micadiag.sys 324 IAT!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM87WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char devName[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(devName); ++i) req.deviceName[i] = devName[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M87_WDK_AUDIT;
        req.outputLength  = sizeof(rep);
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        int32_t ioOk = DeviceIoControlMica(&req);

        bool ok = (ioOk == 1 && rep.magic == micant::abi::MICA_M87_MAGIC &&
                   rep.wdkExportCount == 328u &&
                   rep.avlInitEmptyOk == 1u && rep.avlInsertLookupOk == 1u &&
                   rep.avlBalanceHeightOk == 1u && rep.avlDeleteOk == 1u &&
                   rep.avlCountFinal == 12u && rep.avlDepthPeak <= 5u &&
                   rep.timeRoundtripOk == 1u && rep.timeEpochCheckOk == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 328-WDK AVL GenericTable & UNIX Time Audit (depth=");
        AppDec(rep.avlDepthPeak); AppStr(" mid="); AppDec(rep.avlCountFinal);
        AppStr(" del="); AppDec(rep.avlDeleteOk); AppStr(" time="); AppDec(rep.timeRoundtripOk); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M87 Ring-0 Telemetry (62 Known DLLs, 77 API-Sets, 328 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM87Telemetry tel{};
        int32_t qOk = QueryM87TelemetryMica(&tel);
        bool ok = (qOk == 1 && tel.magic == micant::abi::MICA_M87_MAGIC &&
                   tel.knownDllCount == 62u && tel.apiSetCount >= 77u && tel.wdkExportCount == 328u &&
                   tel.propStoresActive == 0u && tel.werReportsActive == 0u &&
                   tel.werMemBlocksActive == 0u && tel.oleAccObjsActive == 0u &&
                   tel.propCommitsTotal >= 2u && tel.werReportsSubmitted >= 2u &&
                   tel.cryptNetCacheHits >= 2u && tel.wdkAvlTimeCalls >= 50u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M87 Telemetry (DLLs=");
        AppDec(tel.knownDllCount); AppStr(" ApiSets="); AppDec(tel.apiSetCount);
        AppStr(" WDK="); AppDec(tel.wdkExportCount);
        AppStr(" cnetHits="); AppDec(tel.cryptNetCacheHits);
        AppStr(" werSub="); AppDec(tel.werReportsSubmitted);
        AppStr(" wdkCalls="); AppDec(tel.wdkAvlTimeCalls); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 87] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
