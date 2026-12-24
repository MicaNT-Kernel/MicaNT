/**
 * @file win32_dns_trust77_test.cpp
 * @brief Milestone 77 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        Sovereign dnsapi.dll (33rd Known DLL: A/AAAA/CNAME/PTR/MX/TXT/SRV + Resolver Cache),
 *        Sovereign wintrust.dll (34th Known DLL: Live Ed25519 WinVerifyTrust + CryptCAT SHA-256),
 *        AP-Core Concurrency & HCATADMIN Auto-Reclaim, Unmodified Retail C++23 Utility,
 *        & Landmark 248-Export WDK GuardedMutex / Semaphore / IPv4 Audit!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dns_trust77.hpp"

extern "C" {

struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct Win64Guid { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; };

struct Win64DnsSrvData { void* pNameTarget; uint16_t wPriority; uint16_t wWeight; uint16_t wPort; uint16_t Pad; };
struct Win64DnsMxData  { void* pNameExchange; uint16_t wPreference; uint16_t Pad; };
struct Win64DnsTxtData { uint32_t dwStringCount; uint32_t pad0; void* pStringArray[1]; };
struct Win64DnsRecord {
    Win64DnsRecord* pNext;
    void*           pName;
    uint16_t        wType;
    uint16_t        wDataLength;
    uint32_t        Flags;
    uint32_t        dwTtl;
    uint32_t        dwReserved;
    union {
        uint32_t        IpAddress;
        uint8_t         Ip6Address[16];
        void*           pNameHost;
        Win64DnsMxData  MX;
        Win64DnsTxtData TXT;
        Win64DnsSrvData SRV;
        uint8_t         raw[56];
    } Data;
};
static_assert(sizeof(Win64DnsRecord) == 88);

struct Win64DnsCacheEntry {
    Win64DnsCacheEntry* pNext;
    wchar_t*            pszName;
    uint16_t            wType;
    uint16_t            wDataLength;
    uint32_t            dwFlags;
};

struct Win64WintrustFileInfo {
    uint32_t cbStruct; uint32_t pad0;
    const wchar_t* pcwszFilePath;
    void* hFile; void* pgKnownSubject;
};
static_assert(sizeof(Win64WintrustFileInfo) == 32);

struct Win64WintrustData {
    uint32_t cbStruct; uint32_t pad0;
    void* pPolicyCallbackData; void* pSIPClientData;
    uint32_t dwUIChoice; uint32_t fdwRevocationChecks;
    uint32_t dwUnionChoice; uint32_t pad1;
    Win64WintrustFileInfo* pFile;
    uint32_t dwStateAction; uint32_t pad2;
    void* hWVTStateData; const wchar_t* pwszURLReference;
    uint32_t dwProvFlags; uint32_t dwUIContext;
};
static_assert(sizeof(Win64WintrustData) == 80);

struct Win64CatalogInfo { uint32_t cbStruct; wchar_t wszCatalogFile[260]; };
static_assert(sizeof(Win64CatalogInfo) == 524);

struct Win64CryptProviderSigner {
    uint32_t cbStruct; uint32_t pad0;
    uint32_t trustStatus; uint32_t pad1;
    uint8_t  imageSha256[32];
    wchar_t  subjectName[64];
};
struct Win64CryptProviderData {
    uint32_t cbStruct; uint32_t trustStatus;
    Win64CryptProviderSigner signer;
};

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* path, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t attr, void* tmpl) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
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
__declspec(dllimport) int32_t  QueryDnsTrust77TelemetryMica(micant::abi::MicaDnsTrust77Telemetry* outTel) noexcept;

// --- Dynamic Imports: dnsapi.dll (33rd Known DLL!) ---
__declspec(dllimport) uint32_t DnsQuery_W(const wchar_t* n, uint16_t t, uint32_t o, void* e, Win64DnsRecord** r, void** p) noexcept;
__declspec(dllimport) uint32_t DnsQuery_A(const char* n, uint16_t t, uint32_t o, void* e, Win64DnsRecord** r, void** p) noexcept;
__declspec(dllimport) void     DnsFree(void* pData, uint32_t freeType) noexcept;
__declspec(dllimport) void     DnsRecordListFree(void* pList, uint32_t freeType) noexcept;
__declspec(dllimport) int32_t  DnsNameCompare_W(const wchar_t* n1, const wchar_t* n2) noexcept;
__declspec(dllimport) int32_t  DnsNameCompare_A(const char* n1, const char* n2) noexcept;
__declspec(dllimport) uint32_t DnsValidateName_W(const wchar_t* n, uint32_t f) noexcept;
__declspec(dllimport) uint32_t DnsValidateName_A(const char* n, uint32_t f) noexcept;
__declspec(dllimport) int32_t  DnsRecordCompare(const Win64DnsRecord* r1, const Win64DnsRecord* r2) noexcept;
__declspec(dllimport) Win64DnsRecord* DnsRecordCopyEx(const Win64DnsRecord* r, uint32_t cIn, uint32_t cOut) noexcept;
__declspec(dllimport) int32_t  DnsFlushResolverCache() noexcept;
__declspec(dllimport) int32_t  DnsFlushResolverCacheEntry_W(const wchar_t* n) noexcept;
__declspec(dllimport) int32_t  DnsGetCacheDataTable(Win64DnsCacheEntry** ppEntry) noexcept;
__declspec(dllimport) uint32_t DnsAddCacheEntryMicaA(const char* n, uint16_t t, uint32_t ip, uint32_t ttl, const char* tgt) noexcept;

// --- Dynamic Imports: wintrust.dll (34th Known DLL!) ---
__declspec(dllimport) int32_t  WinVerifyTrust(void* hw, const Win64Guid* act, Win64WintrustData* d) noexcept;
__declspec(dllimport) Win64CryptProviderData*   WTHelperProvDataFromStateData(void* h) noexcept;
__declspec(dllimport) Win64CryptProviderSigner* WTHelperGetProvSignerFromChain(Win64CryptProviderData* pd, uint32_t idx, int32_t cs, uint32_t cidx) noexcept;
__declspec(dllimport) int32_t  CryptCATAdminAcquireContext(void** ph, const Win64Guid* sub, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  CryptCATAdminReleaseContext(void* h, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  CryptCATAdminCalcHashFromFileHandle(void* hf, uint32_t* pcb, uint8_t* pb, uint32_t fl) noexcept;
__declspec(dllimport) void*    CryptCATAdminEnumCatalogFromHash(void* h, const uint8_t* pb, uint32_t cb, uint32_t fl, void** prev) noexcept;
__declspec(dllimport) int32_t  CryptCATAdminReleaseCatalogContext(void* h, void* hi, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  CryptCATCatalogInfoFromContext(void* hi, Win64CatalogInfo* ci, uint32_t fl) noexcept;
__declspec(dllimport) void*    CryptCATOpen(const wchar_t* p, uint32_t fl, void* hp, uint32_t pv, uint32_t enc) noexcept;
__declspec(dllimport) int32_t  CryptCATClose(void* h) noexcept;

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

static constexpr Win64Guid kActionVerifyV2 =
    {0x00AAC56Bu, 0xCD44u, 0x11D0u, {0x8C,0xC2,0x00,0xC0,0x4F,0xC2,0x95,0xEE}};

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

struct ApDnsTrustCtx {
    volatile uint32_t cpuId;
    volatile uint32_t ok;
};

static uint32_t ApDnsTrustWorker(void* param) noexcept {
    auto* ctx = static_cast<ApDnsTrustCtx*>(param);
    if (!ctx) return 1u;
    ctx->cpuId = GetCurrentProcessorNumber();

    Win64DnsRecord* r = nullptr;
    bool dnsOk = (DnsQuery_W(L"micant.local", micant::abi::MICA_DNS_TYPE_A, 0u, nullptr, &r, nullptr) == 0u &&
                  r != nullptr && r->Data.IpAddress == 0x0F02000Au);
    if (r) DnsRecordListFree(r, 1u);

    void* hCat = nullptr;
    bool catOk = (CryptCATAdminAcquireContext(&hCat, nullptr, 0u) != 0 && hCat != nullptr &&
                  CryptCATAdminReleaseContext(hCat, 0u) != 0);

    ctx->ok = (dnsOk && catOk) ? 1u : 0u;
    return ctx->ok ? 0u : 2u;
}

static void RunCatLeakChild() noexcept {
    // Open 2 Ring-0 HCATADMIN handles and exit WITHOUT releasing -> Ring-0 4-point exit auto-reclaim!
    void *h1 = nullptr, *h2 = nullptr;
    int32_t ok1 = CryptCATAdminAcquireContext(&h1, nullptr, 0u);
    int32_t ok2 = CryptCATAdminAcquireContext(&h2, nullptr, 0u);
    ExitProcess((ok1 && ok2 && h1 && h2) ? 0x7Bu : 0xEEu);
}

} // namespace

void mainCRTStartup() noexcept {
    if (WContains(GetCommandLineW(), L"/cat-leak")) {
        RunCatLeakChild();
        return;
    }

    void* hOut = GetStdHandle(0xFFFFFFF5u);
    AppStr("=== [MILESTONE 77] Sovereign dnsapi.dll (33) + wintrust.dll (34) + Retail C++23 + 248-WDK ===\r\n");
    Flush(hOut);

    uint32_t passed = 0u;
    uint8_t  ring0KernelSha256[32]{};

    // ------------------------------------------------------------------------
    // Test 1: Sovereign dnsapi.dll Multi-Record Resolution (A/AAAA/CNAME/PTR/MX/TXT/SRV)
    // ------------------------------------------------------------------------
    {
        uint32_t hits = 0u;
        Win64DnsRecord* rA = nullptr;
        if (DnsQuery_W(L"micant.local", micant::abi::MICA_DNS_TYPE_A, 0u, nullptr, &rA, nullptr) == 0u &&
            rA && rA->Data.IpAddress == 0x0F02000Au) {
            ++hits;
            Win64DnsRecord* rCopy = DnsRecordCopyEx(rA, 1u, 1u);
            if (rCopy && DnsRecordCompare(rA, rCopy) != 0) ++hits;
            if (rCopy) DnsFree(rCopy, 1u);
            DnsRecordListFree(rA, 1u);
        }

        Win64DnsRecord* rAaaa = nullptr;
        if (DnsQuery_W(L"localhost", micant::abi::MICA_DNS_TYPE_AAAA, 0u, nullptr, &rAaaa, nullptr) == 0u &&
            rAaaa && rAaaa->Data.Ip6Address[15] == 1u) {
            ++hits;
            DnsFree(rAaaa, 1u);
        }

        Win64DnsRecord* rCname = nullptr;
        if (DnsQuery_W(L"www.micant.local", micant::abi::MICA_DNS_TYPE_CNAME, 0u, nullptr, &rCname, nullptr) == 0u &&
            rCname && WStrEq(static_cast<const wchar_t*>(rCname->Data.pNameHost), L"micant.local")) {
            ++hits;
            DnsFree(rCname, 1u);
        }

        Win64DnsRecord* rPtr = nullptr;
        if (DnsQuery_A("1.0.0.127.in-addr.arpa", micant::abi::MICA_DNS_TYPE_PTR, 0u, nullptr, &rPtr, nullptr) == 0u &&
            rPtr && ContainsStr(static_cast<const char*>(rPtr->Data.pNameHost), 16u, "localhost")) {
            ++hits;
            DnsFree(rPtr, 1u);
        }

        Win64DnsRecord* rMx = nullptr;
        if (DnsQuery_W(L"micant.local", micant::abi::MICA_DNS_TYPE_MX, 0u, nullptr, &rMx, nullptr) == 0u &&
            rMx && rMx->Data.MX.wPreference == 10u && WStrEq(static_cast<const wchar_t*>(rMx->Data.MX.pNameExchange), L"mail.micant.local")) {
            ++hits;
            DnsFree(rMx, 1u);
        }

        Win64DnsRecord* rTxt = nullptr;
        if (DnsQuery_W(L"micant.local", micant::abi::MICA_DNS_TYPE_TEXT, 0u, nullptr, &rTxt, nullptr) == 0u &&
            rTxt && rTxt->Data.TXT.dwStringCount == 1u &&
            WContains(static_cast<const wchar_t*>(rTxt->Data.TXT.pStringArray[0]), L"v=spf1")) {
            ++hits;
            DnsFree(rTxt, 1u);
        }

        Win64DnsRecord* rSrv = nullptr;
        if (DnsQuery_W(L"_ldap._tcp.micant.local", micant::abi::MICA_DNS_TYPE_SRV, 0u, nullptr, &rSrv, nullptr) == 0u &&
            rSrv && rSrv->Data.SRV.wPort == 389u && rSrv->Data.SRV.wWeight == 100u) {
            ++hits;
            DnsFree(rSrv, 1u);
        }

        bool ok = (hits == 8u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign dnsapi.dll Multi-Record Resolution (checks=");
        AppDec(hits); AppStr("/8)\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign dnsapi.dll Name Validation, Compare & Dynamic Cache Flush
    // ------------------------------------------------------------------------
    {
        bool valOk = (DnsValidateName_W(L"micant.local", 0u) == 0u &&
                      DnsValidateName_W(L"_ldap._tcp.micant.local", 0u) == micant::abi::MICA_DNS_ERROR_NON_RFC_NAME &&
                      DnsValidateName_A("bad host!", 0u) == 123u &&
                      DnsNameCompare_W(L"MICANT.LOCAL.", L"micant.local") != 0 &&
                      DnsNameCompare_A("dns.google.", "DNS.GOOGLE") != 0 &&
                      DnsNameCompare_A("a.local", "b.local") == 0);

        uint32_t addSt = DnsAddCacheEntryMicaA("temp77.micant.local", micant::abi::MICA_DNS_TYPE_A, 0x4D4D0A0Au, 120u, nullptr);
        Win64DnsRecord* rTmp = nullptr;
        bool tmpHit = (addSt == 0u &&
                       DnsQuery_W(L"temp77.micant.local", micant::abi::MICA_DNS_TYPE_A, 0u, nullptr, &rTmp, nullptr) == 0u &&
                       rTmp && rTmp->Data.IpAddress == 0x4D4D0A0Au);
        if (rTmp) DnsFree(rTmp, 1u);

        Win64DnsCacheEntry* tbl = nullptr;
        uint32_t tblCnt = 0u;
        bool sawTmpInTbl = false;
        if (DnsGetCacheDataTable(&tbl) && tbl) {
            Win64DnsCacheEntry* cur = tbl;
            while (cur) {
                ++tblCnt;
                if (WStrEq(cur->pszName, L"temp77.micant.local")) sawTmpInTbl = true;
                Win64DnsCacheEntry* nxt = cur->pNext;
                DnsFree(cur, 0u);
                cur = nxt;
            }
        }

        // Single-entry flush removes temp77; full flush preserves built-in micant.local!
        DnsFlushResolverCacheEntry_W(L"temp77.micant.local");
        Win64DnsRecord* rGone = nullptr;
        bool flushedGone = (DnsQuery_W(L"temp77.micant.local", micant::abi::MICA_DNS_TYPE_A, 0u, nullptr, &rGone, nullptr)
                            == micant::abi::MICA_DNS_ERROR_RCODE_NAME_ERROR);
        DnsFlushResolverCache();
        Win64DnsRecord* rStill = nullptr;
        bool builtinKept = (DnsQuery_W(L"micant.local", micant::abi::MICA_DNS_TYPE_A, 0u, nullptr, &rStill, nullptr) == 0u &&
                            rStill && rStill->Data.IpAddress == 0x0F02000Au);
        if (rStill) DnsFree(rStill, 1u);

        bool ok = (valOk && tmpHit && sawTmpInTbl && tblCnt >= 11u && flushedGone && builtinKept);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign dnsapi.dll Validation & Cache (tbl=");
        AppDec(tblCnt); AppStr(" flush="); AppDec(flushedGone ? 1u : 0u);
        AppStr(" kept="); AppDec(builtinKept ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign wintrust.dll Live Ed25519 Authenticode WinVerifyTrust
    // ------------------------------------------------------------------------
    {
        Win64WintrustFileInfo fi{};
        fi.cbStruct      = sizeof(fi);
        fi.pcwszFilePath = L"C:\\Windows\\System32\\ntoskrnl.exe";

        Win64WintrustData wtd{};
        wtd.cbStruct      = sizeof(wtd);
        wtd.dwUIChoice    = 2u; // WTD_UI_NONE
        wtd.dwUnionChoice = 1u; // WTD_CHOICE_FILE
        wtd.pFile         = &fi;
        wtd.dwStateAction = 1u; // WTD_STATEACTION_VERIFY

        int32_t stSigned = WinVerifyTrust(nullptr, &kActionVerifyV2, &wtd);
        bool signerOk = false;
        if (auto* pd = WTHelperProvDataFromStateData(wtd.hWVTStateData)) {
            if (auto* sg = WTHelperGetProvSignerFromChain(pd, 0u, 0, 0u)) {
                memcpy(ring0KernelSha256, sg->imageSha256, 32u);
                signerOk = WContains(sg->subjectName, L"MicaNT Sovereign Kernel Root CA");
            }
        }
        wtd.dwStateAction = 2u; // WTD_STATEACTION_CLOSE
        int32_t stClose = WinVerifyTrust(nullptr, &kActionVerifyV2, &wtd);

        Win64WintrustFileInfo fiU{};
        fiU.cbStruct      = sizeof(fiU);
        fiU.pcwszFilePath = L"C:\\MicaNT\\system.ini";
        Win64WintrustData wtdU{};
        wtdU.cbStruct      = sizeof(wtdU);
        wtdU.dwUIChoice    = 2u;
        wtdU.dwUnionChoice = 1u;
        wtdU.pFile         = &fiU;
        int32_t stUnsigned = WinVerifyTrust(nullptr, &kActionVerifyV2, &wtdU);

        bool ok = (stSigned == 0 && signerOk && stClose == 0 && wtd.hWVTStateData == nullptr &&
                   static_cast<uint32_t>(stUnsigned) == micant::abi::MICA_TRUST_E_NOSIGNATURE);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign wintrust.dll Live Ed25519 WinVerifyTrust (signed=");
        AppDec(stSigned == 0 ? 1u : 0u); AppStr(" signer="); AppDec(signerOk ? 1u : 0u);
        AppStr(" unsigned="); AppHex(static_cast<uint32_t>(stUnsigned), 8u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign wintrust.dll Live CryptCAT SHA-256 & System Catalog Lookup
    // ------------------------------------------------------------------------
    {
        void* hCatAdmin = nullptr;
        bool acqOk = (CryptCATAdminAcquireContext(&hCatAdmin, nullptr, 0u) != 0 && hCatAdmin != nullptr);
        void* hFile = CreateFileW(L"C:\\Windows\\System32\\ntoskrnl.exe", 0x80000000u, 1u, nullptr, 3u, 0u, nullptr);
        void* const kInv = reinterpret_cast<void*>(~static_cast<uintptr_t>(0u));

        uint32_t hashLen = 0u;
        uint8_t  r3Hash[32]{};
        bool twoCallOk = false, hashMatchR0 = false, catFoundOk = false, catOpenOk = false;
        if (acqOk && hFile != kInv) {
            CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, nullptr, 0u);
            if (GetLastError() == 122u && hashLen == 32u) {
                twoCallOk = true;
                if (CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, r3Hash, 0u) && hashLen == 32u) {
                    hashMatchR0 = true;
                    for (int i = 0; i < 32; ++i) {
                        if (r3Hash[i] != ring0KernelSha256[i]) { hashMatchR0 = false; break; }
                    }
                    void* hInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, r3Hash, hashLen, 0u, nullptr);
                    if (hInfo) {
                        Win64CatalogInfo ci{}; ci.cbStruct = sizeof(ci);
                        if (CryptCATCatalogInfoFromContext(hInfo, &ci, 0u) &&
                            WContains(ci.wszCatalogFile, L"micant_core.cat")) {
                            catFoundOk = true;
                            void* hCat = CryptCATOpen(ci.wszCatalogFile, 0u, nullptr, 0u, 0u);
                            if (hCat != kInv && CryptCATClose(hCat) != 0) catOpenOk = true;
                        }
                        CryptCATAdminReleaseCatalogContext(hCatAdmin, hInfo, 0u);
                    }
                }
            }
        }
        if (hFile != kInv) CloseHandle(hFile);
        bool relOk = (hCatAdmin && CryptCATAdminReleaseContext(hCatAdmin, 0u) != 0);

        bool ok = (acqOk && twoCallOk && hashMatchR0 && catFoundOk && catOpenOk && relOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign wintrust.dll CryptCAT SHA-256 & Catalog (twoCall=");
        AppDec(twoCallOk ? 1u : 0u); AppStr(" r3==r0="); AppDec(hashMatchR0 ? 1u : 0u);
        AppStr(" cat="); AppDec(catFoundOk ? 1u : 0u); AppStr(" open="); AppDec(catOpenOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 5: AP-Core Concurrent DNS/Trust & Ring-0 HCATADMIN Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDnsTrust77Telemetry tBefore{};
        QueryDnsTrust77TelemetryMica(&tBefore);

        ApDnsTrustCtx apCtx{ 0u, 0u };
        uint32_t tid = 0u;
        void* hTh = CreateThread(nullptr, 0u, ApDnsTrustWorker, &apCtx, 0u, &tid);
        if (hTh) { WaitForSingleObject(hTh, 5000u); CloseHandle(hTh); }

        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_dns_trust77_test.exe /cat-leak";
        uint32_t childExit = 0u;
        if (CreateProcessW(L"C:\\Windows\\System32\\win32_dns_trust77_test.exe", cmdLine,
                           nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 5000u);
            GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        micant::abi::MicaDnsTrust77Telemetry tAfter{};
        QueryDnsTrust77TelemetryMica(&tAfter);
        uint32_t reclDelta = tAfter.catHandlesAutoReclaimed - tBefore.catHandlesAutoReclaimed;
        bool ok = (apCtx.cpuId >= 1u && apCtx.ok == 1u && childExit == 0x7Bu &&
                   reclDelta == 2u && tAfter.catHandlesActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: AP-Core DNS/Trust & HCATADMIN Auto-Reclaim (apCpu=");
        AppDec(apCtx.cpuId); AppStr(" leakExit="); AppHex(childExit, 2u);
        AppStr(" recl=+"); AppDec(reclDelta); AppStr(" active="); AppDec(tAfter.catHandlesActive); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 6: Unmodified Retail C++23 DNS & Authenticode Utility (Exit=0x77)
    // ------------------------------------------------------------------------
    {
        void *hRd = nullptr, *hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        uint32_t exitCode = 0u, totalRd = 0u;
        char capBuf[256]{};
        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            StartupInfoW si{}; si.cb = sizeof(si);
            si.dwFlags    = 0x00000100u; // STARTF_USESTDHANDLES
            si.hStdOutput = hWr;
            si.hStdError  = hWr;
            ProcessInfo pi{};
            wchar_t cmd[] = L"C:\\Windows\\System32\\unmod_dns_trust_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_dns_trust_cxx23.exe", cmd,
                               nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                GetExitCodeProcess(pi.hProcess, &exitCode);
                uint32_t got = 0u;
                if (ReadFile(hRd, capBuf, sizeof(capBuf) - 1u, &got, nullptr)) totalRd = got;
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }

        bool ok = (exitCode == 0x77u && totalRd > 30u &&
                   ContainsStr(capBuf, totalRd, "M77_UNMOD_CXX23:") &&
                   ContainsStr(capBuf, totalRd, "ip=10.0.2.15") &&
                   ContainsStr(capBuf, totalRd, "srv=389") &&
                   ContainsStr(capBuf, totalRd, "cat=micant_core.cat"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 DNS/Trust Utility (exit=");
        AppHex(exitCode, 2u); AppStr(" stdoutBytes="); AppDec(totalRd); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 248-Export WDK GuardedMutex, Semaphore & IPv4 Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDnsTrust77WdkAuditReply r{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) req.deviceName[i] = kDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_DNSTRUST77_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&r);
        req.outputLength  = sizeof(r);
        int32_t ioOk = DeviceIoControlMica(&req);

        bool ok = (ioOk != 0 && r.magic == micant::abi::MICA_DNS_TRUST77_MAGIC &&
                   r.wdkTotalExports >= 248u &&
                   r.gmutexInitAcqRelOk == 1u && r.gmutexTryAcqBusyRejectOk == 1u &&
                   r.gmutexApcDepthObserved == 1u &&
                   r.semReadInitialState == 1u && r.semReadAfterReleaseState == 3u &&
                   r.ipv4AnsiFmtOk == 1u && r.ipv4WideFmtOk == 1u &&
                   r.ipv4ParseOk == 1u && r.ipv4ParsedValue == 0x2A4DA8C0u &&
                   r.ipv4BadRejectOk == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 248-Export WDK GuardedMutex/Sem/IPv4 Audit (exports=");
        AppDec(r.wdkTotalExports); AppStr(" gm="); AppDec(r.gmutexInitAcqRelOk);
        AppStr("/"); AppDec(r.gmutexTryAcqBusyRejectOk);
        AppStr(" sem="); AppDec(r.semReadInitialState); AppStr("->"); AppDec(r.semReadAfterReleaseState);
        AppStr(" ipv4="); AppDec(r.ipv4AnsiFmtOk); AppStr("/"); AppDec(r.ipv4WideFmtOk);
        AppStr("/"); AppDec(r.ipv4ParseOk); AppStr("/"); AppDec(r.ipv4BadRejectOk); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak Milestone 77 Telemetry Seal
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDnsTrust77Telemetry tel{};
        int32_t qOk = QueryDnsTrust77TelemetryMica(&tel);
        bool ok = (qOk != 0 && tel.magic == micant::abi::MICA_DNS_TRUST77_MAGIC &&
                   tel.dnsQueriesTotal >= 10u && tel.dnsCacheHits >= 9u &&
                   tel.dnsCacheEntriesActive == 11u && tel.dnsCacheFlushes >= 2u &&
                   tel.catHandlesActive == 0u && tel.catHandlesAutoReclaimed >= 2u &&
                   tel.trustVerifiesSucceeded >= 2u && tel.trustVerifiesRejected >= 2u &&
                   tel.catalogLookupsTotal >= 2u && tel.apDnsTrustCalls >= 2u &&
                   tel.wdkDnsTrustCalls >= 8u && tel.wdkExportCount >= 248u &&
                   tel.knownDllCount == 34u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M77 Telemetry (dns=");
        AppDec(tel.dnsQueriesTotal); AppStr("/"); AppDec(tel.dnsCacheHits);
        AppStr(" act="); AppDec(tel.dnsCacheEntriesActive);
        AppStr(" catAct="); AppDec(tel.catHandlesActive); AppStr(" recl="); AppDec(tel.catHandlesAutoReclaimed);
        AppStr(" trust="); AppDec(tel.trustVerifiesSucceeded); AppStr("/"); AppDec(tel.trustVerifiesRejected);
        AppStr(" catLk="); AppDec(tel.catalogLookupsTotal); AppStr(" ap="); AppDec(tel.apDnsTrustCalls);
        AppStr(" wdk="); AppDec(tel.wdkExportCount); AppStr(" dlls="); AppDec(tel.knownDllCount); AppStr(")\r\n");
        Flush(hOut);
    }

    AppStr("=== [MILESTONE 77] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    Flush(hOut);
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
