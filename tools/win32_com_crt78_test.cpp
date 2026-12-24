/**
 * @file win32_com_crt78_test.cpp
 * @brief Milestone 78 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        Sovereign msvcrt.dll (35th Known DLL: Classic 48B __iob_func + C99 Runtime),
 *        Sovereign combase.dll (36th Known DLL: COM Apartments/GUIDs/MTA + WinRT Ro-APIs & 24B HSTRING),
 *        Unmodified Retail Classic MSVCRT C99 & Modern COM/WinRT C++23 Binaries,
 *        AP-Core Concurrency & Ring-0 0x6A Handle Auto-Reclaim,
 *        & Landmark 256-Export (2^8) WDK RFC 5952 IPv6 + RTL_BITMAP Audit!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/com_runtime78.hpp"

extern "C" {

struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct Win64HStringHeader {
    uint32_t       flags;
    uint32_t       length;
    uint32_t       refCount;
    uint32_t       magic;
    const wchar_t* stringRef;
};
static_assert(sizeof(Win64HStringHeader) == 24);

struct ComUnknownVtbl {
    int32_t  (*QueryInterface)(void* self, const micant::abi::MicaComGuid16* riid, void** ppvObject);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
};
struct ComUnknown { const ComUnknownVtbl* lpVtbl; };

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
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
__declspec(dllimport) int32_t  QueryComRt78TelemetryMica(micant::abi::MicaComRt78Telemetry* outTel) noexcept;

// --- Dynamic Imports: combase.dll (36th Known DLL!) ---
__declspec(dllimport) int32_t  RoInitialize(uint32_t initType) noexcept;
__declspec(dllimport) void     RoUninitialize() noexcept;
__declspec(dllimport) int32_t  CoGetApartmentType(int32_t* pAptType, int32_t* pAptQualifier) noexcept;
__declspec(dllimport) int32_t  CoCreateGuid(micant::abi::MicaComGuid16* pguid) noexcept;
__declspec(dllimport) int32_t  IsEqualGUID(const micant::abi::MicaComGuid16* g1, const micant::abi::MicaComGuid16* g2) noexcept;
__declspec(dllimport) int32_t  StringFromGUID2(const micant::abi::MicaComGuid16* rguid, wchar_t* lpsz, int32_t cchMax) noexcept;
__declspec(dllimport) int32_t  CLSIDFromString(const wchar_t* lpsz, micant::abi::MicaComGuid16* pclsid) noexcept;
__declspec(dllimport) int32_t  CoIncrementMTAUsage(void** pCookie) noexcept;
__declspec(dllimport) int32_t  CoDecrementMTAUsage(void* cookie) noexcept;
__declspec(dllimport) int32_t  WindowsCreateString(const wchar_t* src, uint32_t len, void** str) noexcept;
__declspec(dllimport) int32_t  WindowsCreateStringReference(const wchar_t* src, uint32_t len, Win64HStringHeader* hdr, void** str) noexcept;
__declspec(dllimport) int32_t  WindowsDeleteString(void* str) noexcept;
__declspec(dllimport) int32_t  WindowsDuplicateString(void* str, void** newStr) noexcept;
__declspec(dllimport) const wchar_t* WindowsGetStringRawBuffer(void* str, uint32_t* len) noexcept;
__declspec(dllimport) uint32_t WindowsGetStringLen(void* str) noexcept;
__declspec(dllimport) int32_t  WindowsIsStringEmpty(void* str) noexcept;
__declspec(dllimport) int32_t  WindowsCompareStringOrdinal(void* s1, void* s2, int32_t* res) noexcept;
__declspec(dllimport) int32_t  WindowsConcatString(void* s1, void* s2, void** newStr) noexcept;
__declspec(dllimport) int32_t  WindowsSubstringWithSpecifiedLength(void* str, uint32_t startIdx, uint32_t len, void** newStr) noexcept;
__declspec(dllimport) int32_t  WindowsTrimStringStart(void* str, void* trimStr, void** newStr) noexcept;
__declspec(dllimport) int32_t  WindowsTrimStringEnd(void* str, void* trimStr, void** newStr) noexcept;
__declspec(dllimport) int32_t  RoActivateInstance(void* activatableClassId, void** instance) noexcept;
__declspec(dllimport) uint64_t ComRegisterActivatableClassMica(const micant::abi::MicaComGuid16* clsid, const char* classId) noexcept;
__declspec(dllimport) int32_t  ComRevokeClassHandleMica(uint64_t regHandle) noexcept;

// --- Dynamic Imports: msvcrt.dll (35th Known DLL!) ---
__declspec(dllimport) void*    __iob_func() noexcept;
__declspec(dllimport) void*    malloc(size_t sz) noexcept;
__declspec(dllimport) void*    realloc(void* p, size_t sz) noexcept;
__declspec(dllimport) void     free(void* p) noexcept;
__declspec(dllimport) int32_t  snprintf(char* buf, size_t cap, const char* fmt, ...) noexcept;
__declspec(dllimport) int32_t  sscanf(const char* str, const char* fmt, ...) noexcept;
__declspec(dllimport) int32_t  _stricmp(const char* a, const char* b) noexcept;
__declspec(dllimport) long     strtol(const char* s, char** endp, int base) noexcept;
__declspec(dllimport) double   strtod(const char* s, char** endp) noexcept;
__declspec(dllimport) void     qsort(void* base, size_t n, size_t sz, int (*cmp)(const void*, const void*)) noexcept;
__declspec(dllimport) void*    bsearch(const void* key, const void* base, size_t n, size_t sz, int (*cmp)(const void*, const void*)) noexcept;
__declspec(dllimport) void*    fopen(const char* path, const char* mode) noexcept;
__declspec(dllimport) size_t   fread(void* buf, size_t sz, size_t cnt, void* f) noexcept;
__declspec(dllimport) int32_t  fclose(void* f) noexcept;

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
    if (!a || !b) return false;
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

static int CmpInt(const void* a, const void* b) noexcept {
    int32_t ia = *static_cast<const int32_t*>(a);
    int32_t ib = *static_cast<const int32_t*>(b);
    return (ia > ib) - (ia < ib);
}

static bool RunChildCapture(
    const wchar_t* exePath,
    wchar_t* cmdLine,
    uint32_t* outExit,
    char* outBuf,
    size_t outCap,
    size_t* outBytes
) noexcept {
    void *hRd = nullptr, *hWr = nullptr;
    SecAttr sa{sizeof(SecAttr), nullptr, 1};
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb         = sizeof(StartupInfoW);
    si.dwFlags    = 0x00000100u; // STARTF_USESTDHANDLES
    si.hStdOutput = hWr;
    si.hStdError  = hWr;

    ProcessInfo pi{};
    int32_t created = CreateProcessW(exePath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    CloseHandle(hWr);
    if (!created) { CloseHandle(hRd); return false; }

    (void)WaitForSingleObject(pi.hProcess, 30000u);
    uint32_t ec = 0xFFFFFFFFu;
    (void)GetExitCodeProcess(pi.hProcess, &ec);
    if (outExit) *outExit = ec;

    size_t total = 0u;
    while (total + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hRd, outBuf + total, static_cast<uint32_t>(outCap - 1u - total), &got, nullptr) || got == 0u) break;
        total += got;
    }
    if (outCap > 0u) outBuf[total] = '\0';
    if (outBytes) *outBytes = total;

    CloseHandle(hRd);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

struct ApComWorkerCtx {
    volatile uint32_t cpuId;
    volatile uint32_t ok;
    uint32_t          idx;
};

static uint32_t ApComWorker(void* param) noexcept {
    auto* ctx = static_cast<ApComWorkerCtx*>(param);
    if (!ctx) return 1u;
    ctx->cpuId = GetCurrentProcessorNumber();

    bool allOk = true;
    for (uint32_t k = 0u; k < 3u && allOk; ++k) {
        micant::abi::MicaComGuid16 g{};
        if (CoCreateGuid(&g) != 0 || ((g.data3 & 0xF000u) != 0x4000u)) { allOk = false; break; }

        Win64HStringHeader hdr{};
        void* hCls = nullptr;
        const wchar_t* kCls = L"Windows.Foundation.Uri";
        void* pInst = nullptr;
        if (WindowsCreateStringReference(kCls, 22u, &hdr, &hCls) != 0 ||
            RoActivateInstance(hCls, &pInst) != 0 || !pInst) {
            allOk = false; break;
        }
        auto* unk = static_cast<ComUnknown*>(pInst);
        (void)unk->lpVtbl->Release(unk);

        uint64_t r0h = ComRegisterActivatableClassMica(&g, "MicaNT.ApWorker.Class");
        if (r0h == 0ULL || ComRevokeClassHandleMica(r0h) == 0) { allOk = false; break; }
    }
    ctx->ok = allOk ? 1u : 0u;
    return allOk ? 0u : 2u;
}

static void RunComLeakChild() noexcept {
    // Open 2 Ring-0 0x6A COM class handles and exit WITHOUT revoking -> 4-point exit auto-reclaim!
    micant::abi::MicaComGuid16 g1{}, g2{};
    (void)CoCreateGuid(&g1);
    (void)CoCreateGuid(&g2);
    uint64_t h1 = ComRegisterActivatableClassMica(&g1, "MicaNT.LeakTest.One");
    uint64_t h2 = ComRegisterActivatableClassMica(&g2, "MicaNT.LeakTest.Two");
    ExitProcess((h1 != 0ULL && h2 != 0ULL && (h1 & 0xFF000000ULL) == micant::abi::MICA_COM_REG_HANDLE_TAG) ? 0x7Bu : 0xEEu);
}

} // namespace

void mainCRTStartup() noexcept {
    if (WContains(GetCommandLineW(), L"/com-leak")) {
        RunComLeakChild();
        return;
    }

    void* hOut = GetStdHandle(0xFFFFFFF5u);
    AppStr("=== [MILESTONE 78] Sovereign msvcrt.dll (35) + combase.dll (36) + WinRT + Retail MSVCRT/COM + 256-WDK ===\r\n");
    Flush(hOut);

    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign combase.dll WinRT HSTRING Lifecycle (24B Fast-Pass + Heap)
    // ------------------------------------------------------------------------
    {
        void *hHeap = nullptr, *hRef = nullptr, *hDup = nullptr, *hCat = nullptr;
        void *hSub = nullptr, *hTrimSrc = nullptr, *hTrimPat = nullptr, *hTrim1 = nullptr, *hTrim2 = nullptr;
        Win64HStringHeader refHdr{};
        const wchar_t* kRefLit = L"-ComBase78";
        int32_t cmp1 = 99, cmp2 = 99;

        bool ok = (WindowsIsStringEmpty(nullptr) == 1) &&
                  (WindowsCreateString(L"MicaNT", 6u, &hHeap) == 0) &&
                  (WindowsIsStringEmpty(hHeap) == 0) &&
                  (WindowsGetStringLen(hHeap) == 6u) &&
                  (WindowsCreateStringReference(kRefLit, 10u, &refHdr, &hRef) == 0) &&
                  (WindowsDuplicateString(hRef, &hDup) == 0) &&
                  (hDup != hRef) && // Reference promoted to heap HSTRING!
                  (WindowsConcatString(hHeap, hDup, &hCat) == 0) &&
                  (WindowsSubstringWithSpecifiedLength(hCat, 7u, 9u, &hSub) == 0) &&
                  (WindowsCompareStringOrdinal(hHeap, hCat, &cmp1) == 0 && cmp1 < 0) &&
                  (WindowsCompareStringOrdinal(hRef, hDup, &cmp2) == 0 && cmp2 == 0);

        uint32_t catLen = 0u, subLen = 0u;
        const wchar_t* catW = WindowsGetStringRawBuffer(hCat, &catLen);
        const wchar_t* subW = WindowsGetStringRawBuffer(hSub, &subLen);
        ok = ok && catLen == 16u && WStrEq(catW, L"MicaNT-ComBase78") &&
                   subLen == 9u && WStrEq(subW, L"ComBase78");

        ok = ok && (WindowsCreateString(L"__MicaNT__", 10u, &hTrimSrc) == 0) &&
                   (WindowsCreateString(L"_", 1u, &hTrimPat) == 0) &&
                   (WindowsTrimStringStart(hTrimSrc, hTrimPat, &hTrim1) == 0) &&
                   (WindowsTrimStringEnd(hTrim1, hTrimPat, &hTrim2) == 0) &&
                   WStrEq(WindowsGetStringRawBuffer(hTrim2, nullptr), L"MicaNT");

        WindowsDeleteString(hTrim2); WindowsDeleteString(hTrim1);
        WindowsDeleteString(hTrimPat); WindowsDeleteString(hTrimSrc);
        WindowsDeleteString(hSub); WindowsDeleteString(hCat);
        WindowsDeleteString(hDup); WindowsDeleteString(hRef); WindowsDeleteString(hHeap);

        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign combase.dll WinRT HSTRING Lifecycle (len=");
        AppDec(catLen); AppStr(" sub="); AppDec(subLen); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign combase.dll COM Apartments, RFC 4122 v4 GUIDs, MTA & RoActivateInstance
    // ------------------------------------------------------------------------
    {
        int32_t apt = -99, qual = -99;
        int32_t hrUninit = CoGetApartmentType(&apt, &qual);
        int32_t hrMta1   = RoInitialize(1u); // RO_INIT_MULTITHREADED
        int32_t hrMta2   = RoInitialize(1u); // S_FALSE (1)
        int32_t hrChg    = RoInitialize(0u); // RPC_E_CHANGED_MODE (0x80010106)
        int32_t hrApt    = CoGetApartmentType(&apt, &qual);

        micant::abi::MicaComGuid16 g1{}, g2{}, gParsed{};
        wchar_t gStr[64]{};
        bool guidOk = (CoCreateGuid(&g1) == 0 && CoCreateGuid(&g2) == 0 &&
                       IsEqualGUID(&g1, &g2) == 0 &&
                       ((g1.data3 & 0xF000u) == 0x4000u) &&
                       ((g1.data4[0] & 0xC0u) == 0x80u) &&
                       StringFromGUID2(&g1, gStr, 64) == 39 &&
                       CLSIDFromString(gStr, &gParsed) == 0 &&
                       IsEqualGUID(&g1, &gParsed) == 1);

        void* mtaCookie = nullptr;
        bool mtaOk = (CoIncrementMTAUsage(&mtaCookie) == 0 && mtaCookie != nullptr &&
                      CoDecrementMTAUsage(mtaCookie) == 0);

        Win64HStringHeader hdr1{}, hdr2{};
        void *hCls1 = nullptr, *hCls2 = nullptr, *pObj1 = nullptr, *pObj2 = nullptr;
        const wchar_t* kCls1 = L"Windows.Foundation.Uri";
        const wchar_t* kCls2 = L"Windows.System.Profile.AnalyticsInfo";
        bool actOk = (WindowsCreateStringReference(kCls1, 22u, &hdr1, &hCls1) == 0 &&
                      RoActivateInstance(hCls1, &pObj1) == 0 && pObj1 != nullptr &&
                      WindowsCreateStringReference(kCls2, 36u, &hdr2, &hCls2) == 0 &&
                      RoActivateInstance(hCls2, &pObj2) == 0 && pObj2 != nullptr);
        if (pObj1) (void)static_cast<ComUnknown*>(pObj1)->lpVtbl->Release(pObj1);
        if (pObj2) (void)static_cast<ComUnknown*>(pObj2)->lpVtbl->Release(pObj2);

        RoUninitialize();
        RoUninitialize();

        bool ok = (static_cast<uint32_t>(hrUninit) == 0x800401F0u &&
                   hrMta1 == 0 && hrMta2 == 1 &&
                   static_cast<uint32_t>(hrChg) == 0x80010106u &&
                   hrApt == 0 && apt == 1 && guidOk && mtaOk && actOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign combase.dll Apartments/GUID/MTA/WinRT (apt=");
        AppDec(static_cast<uint32_t>(apt)); AppStr(" guid="); AppDec(guidOk ? 1u : 0u);
        AppStr(" winrt="); AppDec(actOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign msvcrt.dll Direct Classic Runtime Verification
    // ------------------------------------------------------------------------
    {
        auto* iobBase = static_cast<uint8_t*>(__iob_func());
        bool iobOk = (iobBase != nullptr);

        auto* arr = static_cast<int32_t*>(malloc(4u * sizeof(int32_t)));
        bool heapSortOk = false;
        if (arr) {
            arr[0] = 90; arr[1] = 15; arr[2] = 256; arr[3] = 78;
            arr = static_cast<int32_t*>(realloc(arr, 5u * sizeof(int32_t)));
            if (arr) {
                arr[4] = 35;
                qsort(arr, 5u, sizeof(int32_t), CmpInt);
                int32_t key = 78;
                auto* hit = static_cast<int32_t*>(bsearch(&key, arr, 5u, sizeof(int32_t), CmpInt));
                heapSortOk = (arr[0] == 15 && arr[4] == 256 && hit != nullptr && *hit == 78);
                free(arr);
            }
        }

        char buf[64]{};
        int32_t nFmt = snprintf(buf, sizeof(buf), "CRT=%d;HEX=%x", 35, 0x78u);
        int32_t sa = 0; uint32_t sb = 0u;
        int32_t nScn = sscanf(buf, "CRT=%d;HEX=%x", &sa, &sb);
        long vL = strtol("0x100", nullptr, 16);
        double vD = strtod("78.25", nullptr);
        bool strOk = (nFmt > 0 && nScn == 2 && sa == 35 && sb == 0x78u &&
                      vL == 256L && vD > 78.24 && vD < 78.26 &&
                      _stricmp("MicaNT-MSVCRT", "micant-msvcrt") == 0);

        bool fileOk = false;
        void* f = fopen("C:\\MicaNT\\system.ini", "rb");
        if (f) {
            char iniBuf[128]{};
            size_t rd = fread(iniBuf, 1u, sizeof(iniBuf) - 1u, f);
            fclose(f);
            fileOk = (rd > 10u && ContainsStr(iniBuf, rd, "[MicaNT]"));
        }

        bool ok = (iobOk && heapSortOk && strOk && fileOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign msvcrt.dll Classic Runtime Audit (sort=");
        AppDec(heapSortOk ? 1u : 0u); AppStr(" str="); AppDec(strOk ? 1u : 0u);
        AppStr(" ntfs="); AppDec(fileOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 4: Unmodified Retail Classic msvcrt.dll C99 Executable (Exit=0x79)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_msvcrt_c99.exe";
        uint32_t ec = 0u;
        char childOut[512]{};
        size_t outLen = 0u;
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_msvcrt_c99.exe", cmd, &ec, childOut, sizeof(childOut), &outLen);
        bool ok = (ran && ec == 0x79u && ContainsStr(childOut, outLen, "M78_UNMOD_MSVCRT: sort=OK"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Unmodified Retail Classic MSVCRT C99 Binary (exit=");
        AppHex(ec, 2u); AppStr(" out="); AppDec(outLen); AppStr("B)\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail Modern COM/WinRT C++23 Executable (Exit=0x78)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_com_winrt_cxx23.exe";
        uint32_t ec = 0u;
        char childOut[512]{};
        size_t outLen = 0u;
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_com_winrt_cxx23.exe", cmd, &ec, childOut, sizeof(childOut), &outLen);
        bool ok = (ran && ec == 0x78u && ContainsStr(childOut, outLen, "M78_UNMOD_COM_WINRT: apt=1 hstr=MicaNT-WinRT uri=OK guid=OK com=0x78"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail Modern COM/WinRT C++23 Binary (exit=");
        AppHex(ec, 2u); AppStr(" out="); AppDec(outLen); AppStr("B)\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 6: AP-Core Concurrent COM/WinRT Stress & Ring-0 0x6A Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaComRt78Telemetry before{};
        (void)QueryComRt78TelemetryMica(&before);

        ApComWorkerCtx ctx[4]{};
        void* th[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            ctx[i].idx = i;
            th[i] = CreateThread(nullptr, 0u, &ApComWorker, &ctx[i], 0u, nullptr);
        }
        uint32_t apOk = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (th[i]) {
                (void)WaitForSingleObject(th[i], 15000u);
                CloseHandle(th[i]);
                if (ctx[i].ok) ++apOk;
            }
        }

        wchar_t leakCmd[] = L"win32_com_crt78_test.exe /com-leak";
        uint32_t leakEc = 0u;
        char leakOut[64]{};
        size_t leakLen = 0u;
        bool ranLeak = RunChildCapture(L"C:\\Windows\\System32\\win32_com_crt78_test.exe", leakCmd, &leakEc, leakOut, sizeof(leakOut), &leakLen);

        micant::abi::MicaComRt78Telemetry after{};
        (void)QueryComRt78TelemetryMica(&after);
        uint32_t reclaimedDelta = after.comRegsAutoReclaimed - before.comRegsAutoReclaimed;

        bool ok = (apOk == 4u && ranLeak && leakEc == 0x7Bu &&
                   reclaimedDelta == 2u && after.comRegsActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: AP-Core COM/WinRT & 0x6A Auto-Reclaim (workers=");
        AppDec(apOk); AppStr("/4 recl=+"); AppDec(reclaimedDelta);
        AppStr(" active="); AppDec(after.comRegsActive); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 256-Export (2^8) WDK RFC 5952 IPv6 & RTL_BITMAP Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaComRt78WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDiagDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(kDiagDev); ++i) req.deviceName[i] = kDiagDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_COMRT78_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioctlOk = DeviceIoControlMica(&req);
        bool ok = (ioctlOk != 0 &&
                   rep.magic == micant::abi::MICA_COM_RT78_MAGIC &&
                   rep.wdkTotalExports == 256u &&
                   rep.ipv6LoopbackFmtOk == 1u &&
                   rep.ipv6LinkLocalFmtOk == 1u &&
                   rep.ipv6WideFmtOk == 1u &&
                   rep.ipv6ParseOk == 1u &&
                   rep.ipv6BadRejectOk == 1u &&
                   rep.bitmapInitSetClearOk == 1u &&
                   rep.bitmapFindAndSetIdx == 4u &&
                   rep.bitmapPopcountObserved == 20u &&
                   rep.bitmapExhaustRejectOk == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 256-Export (2^8) WDK IPv6 & RTL_BITMAP Audit (wdk=");
        AppDec(rep.wdkTotalExports); AppStr(" ip6="); AppDec(rep.ipv6ParseOk);
        AppStr(" bmIdx="); AppDec(rep.bitmapFindAndSetIdx);
        AppStr(" pop="); AppDec(rep.bitmapPopcountObserved); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak Milestone 78 Telemetry Seal
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaComRt78Telemetry tel{};
        int32_t qOk = QueryComRt78TelemetryMica(&tel);
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_COM_RT78_MAGIC &&
                   tel.comRegsActive == 0u &&
                   tel.comRegsAutoReclaimed >= 2u &&
                   tel.comLookupsTotal >= 2u &&
                   tel.winrtActivationsTotal >= 2u &&
                   tel.hstringsTrackedTotal >= 2u &&
                   tel.mtaUsageRefCount == 0u &&
                   tel.guidsGenerated >= 4u &&
                   tel.apComRtCalls >= 2u &&
                   tel.wdkComRtCalls >= 8u &&
                   tel.wdkExportCount == 256u &&
                   tel.knownDllCount == 36u &&
                   tel.apiSetContractCount == 50u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M78 Telemetry (regAct="); AppDec(tel.comRegsActive);
        AppStr(" recl="); AppDec(tel.comRegsAutoReclaimed);
        AppStr(" winrt="); AppDec(tel.winrtActivationsTotal);
        AppStr(" hstr="); AppDec(tel.hstringsTrackedTotal);
        AppStr(" guids="); AppDec(tel.guidsGenerated);
        AppStr(" mta="); AppDec(tel.mtaUsageRefCount);
        AppStr(" ap="); AppDec(tel.apComRtCalls);
        AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(" dlls="); AppDec(tel.knownDllCount);
        AppStr(" apisets="); AppDec(tel.apiSetContractCount);
        AppStr(")\r\n");
        Flush(hOut);
    }

    AppStr("=== [MILESTONE 78] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    Flush(hOut);
    ExitProcess(passed == 8u ? 0u : 1u);
}

} // extern "C"
