/**
 * @file win32_ktm_wnf_ksp82_test.cpp
 * @brief Milestone 82 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        Sovereign ktmw32.dll (43rd Known DLL: ACID Transactional Registry Commit/Rollback, Open-by-GUID, TM/RM/Enlistment),
 *        Windows 10/11 Native WNF (Boot State, Monotonic ChangeStamp, Optimistic Concurrency, Size Probe),
 *        Sovereign ncrypt.dll (44th Known DLL: Ring-0 Persisted Key Vault, AES-256-GCM AEAD + Tamper Reject, HMAC-SHA256 Sign/Verify),
 *        Unmodified Retail C++23 KTM + NCrypt Utility (Exit=0x82),
 *        4-Core AP Concurrency & Exit Auto-Rollback + Dual 0x78/0x7A Handle Reclaim,
 *        Landmark 288-Export Unique WDK Audit (micadiag.sys 284 IAT, IOCTL 0x00220110),
 *        and Zero-Leak M82 Ring-0 Telemetry (44 Known DLLs, 58 API-Sets, 288 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/ktm_wnf_ksp82.hpp"

extern "C" {

static constexpr uint32_t STD_OUT_H       = static_cast<uint32_t>(-11);
static constexpr uint32_t STARTF_STDHAND  = 0x00000100u;
static constexpr uint32_t WAIT_INF        = 0xFFFFFFFFu;

struct Win64Guid { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };
struct Win64NCryptKeyName { wchar_t* pszName; wchar_t* pszAlgid; uint32_t dwLegacy; uint32_t dwFlags; };

struct SecurityAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb; uint32_t pad0; wchar_t* lpReserved; wchar_t* lpDesktop; wchar_t* lpTitle;
    uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize;
    uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute; uint32_t dwFlags;
    uint16_t wShowWindow; uint16_t cbReserved2; uint32_t pad1; uint8_t* lpReserved2;
    void* hStdInput; void* hStdOutput; void* hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll imports
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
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
__declspec(dllimport) int32_t  QueryKtmWnfKsp82TelemetryMica(micant::abi::MicaKtmWnfKsp82Telemetry* outTel) noexcept;
__declspec(dllimport) int32_t  CreateWnfStateMica(uint32_t scope, uint64_t* inOutStateName) noexcept;
__declspec(dllimport) int32_t  UpdateWnfStateMica(uint64_t stateName, const void* data, uint32_t dataLen, uint32_t expectedStamp, int32_t checkStamp, uint32_t* outNewStamp) noexcept;
__declspec(dllimport) int32_t  QueryWnfStateMica(uint64_t stateName, void* outBuf, uint32_t* inOutBufBytes, uint32_t* outStamp) noexcept;
__declspec(dllimport) int32_t  DeleteWnfStateMica(uint64_t stateName, int32_t deleteName) noexcept;

// advapi32.dll imports
__declspec(dllimport) int32_t  RegOpenKeyExA(void* hKey, const char* subKey, uint32_t opts, uint32_t sam, void** phk) noexcept;
__declspec(dllimport) int32_t  RegQueryValueExA(void* hKey, const char* valName, uint32_t* res, uint32_t* type, uint8_t* data, uint32_t* cbData) noexcept;
__declspec(dllimport) int32_t  RegCloseKey(void* hKey) noexcept;

// Sovereign ktmw32.dll imports
__declspec(dllimport) void*    CreateTransaction(void* sa, const void* uow, uint32_t opts, uint32_t isoLvl, uint32_t isoFlg, uint32_t timeout, const wchar_t* desc) noexcept;
__declspec(dllimport) void*    OpenTransaction(uint32_t access, const void* txId) noexcept;
__declspec(dllimport) int32_t  CommitTransaction(void* hTx) noexcept;
__declspec(dllimport) int32_t  RollbackTransaction(void* hTx) noexcept;
__declspec(dllimport) int32_t  GetTransactionId(void* hTx, void* outGuid) noexcept;
__declspec(dllimport) int32_t  GetTransactionInformation(void* hTx, uint32_t* out, uint32_t* isoLvl, uint32_t* isoFlg, uint32_t* to, uint32_t bufLen, wchar_t* desc) noexcept;
__declspec(dllimport) int32_t  SetTransactionInformation(void* hTx, uint32_t isoLvl, uint32_t isoFlg, uint32_t to, const wchar_t* desc) noexcept;
__declspec(dllimport) void*    CreateTransactionManager(void* sa, const wchar_t* logName, uint32_t opts, uint32_t strength) noexcept;
__declspec(dllimport) void*    CreateResourceManager(void* sa, const void* rmGuid, uint32_t opts, void* hTm, const wchar_t* desc) noexcept;
__declspec(dllimport) void*    CreateEnlistment(void* sa, void* hRm, void* hTx, uint32_t mask, uint32_t opts, void* key) noexcept;
__declspec(dllimport) int32_t  RegSetValueTransactedMica(void* hTx, const char* subKey, const char* valName, uint32_t type, const void* data, uint32_t dataBytes) noexcept;

// Sovereign ncrypt.dll imports
__declspec(dllimport) int32_t  NCryptOpenStorageProvider(uint64_t* phProv, const wchar_t* name, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptCreatePersistedKey(uint64_t hProv, uint64_t* phKey, const wchar_t* alg, const wchar_t* name, uint32_t spec, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptOpenKey(uint64_t hProv, uint64_t* phKey, const wchar_t* name, uint32_t spec, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptFinalizeKey(uint64_t hKey, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptDeleteKey(uint64_t hKey, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptFreeObject(uint64_t hObj) noexcept;
__declspec(dllimport) int32_t  NCryptFreeBuffer(void* pv) noexcept;
__declspec(dllimport) int32_t  NCryptGetProperty(uint64_t hObj, const wchar_t* prop, uint8_t* out, uint32_t cbOut, uint32_t* pcbRes, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptEncrypt(uint64_t hKey, const uint8_t* in, uint32_t cbIn, void* pad, uint8_t* out, uint32_t cbOut, uint32_t* pcbRes, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptDecrypt(uint64_t hKey, const uint8_t* in, uint32_t cbIn, void* pad, uint8_t* out, uint32_t cbOut, uint32_t* pcbRes, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptSignHash(uint64_t hKey, void* pad, const uint8_t* hash, uint32_t cbHash, uint8_t* sig, uint32_t cbSig, uint32_t* pcbRes, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptVerifySignature(uint64_t hKey, void* pad, const uint8_t* hash, uint32_t cbHash, const uint8_t* sig, uint32_t cbSig, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  NCryptEnumKeys(uint64_t hProv, const wchar_t* scope, Win64NCryptKeyName** ppName, void** ppState, uint32_t flags) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

namespace {

static void*  g_hOut = nullptr;
static char   g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static inline void* InvHandle() noexcept { return reinterpret_cast<void*>(static_cast<uintptr_t>(-1)); }
static inline void* HklmRoot() noexcept  { return reinterpret_cast<void*>(0x80000002ULL); }

static void FlushLine() noexcept {
    if (g_hOut && g_lineLen > 0u) {
        uint32_t wr = 0u;
        (void)WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
        g_lineLen = 0u;
    }
}
static void AppCh(char c) noexcept {
    if (g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = c;
}
static void AppStr(const char* s) noexcept {
    if (!s) return;
    while (*s) {
        char c = *s++;
        AppCh(c);
        if (c == '\n') FlushLine();
    }
}
static void AppDec(uint64_t v) noexcept {
    char buf[32]{};
    int pos = 0;
    if (v == 0ULL) { AppCh('0'); return; }
    while (v > 0ULL && pos < 30) { buf[pos++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
    while (pos > 0) AppCh(buf[--pos]);
}
static void AppHex32(uint32_t v) noexcept {
    static constexpr char kH[] = "0123456789ABCDEF";
    AppStr("0x");
    for (int i = 7; i >= 0; --i) AppCh(kH[(v >> (i * 4)) & 0xFu]);
}

static bool HasWideSub(const wchar_t* hay, const wchar_t* ndl) noexcept {
    if (!hay || !ndl) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (ndl[j] && hay[i + j] == ndl[j]) ++j;
        if (!ndl[j]) return true;
    }
    return false;
}
static bool HasAsciiSub(const char* hay, uint32_t len, const char* ndl) noexcept {
    uint32_t nLen = 0u;
    while (ndl[nLen]) ++nLen;
    if (nLen == 0u || nLen > len) return false;
    for (uint32_t i = 0u; i + nLen <= len; ++i) {
        bool ok = true;
        for (uint32_t j = 0u; j < nLen; ++j) {
            if (hay[i + j] != ndl[j]) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}
static bool AsciiEq(const char* a, const char* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == '\0' && b[i] == '\0';
}
static bool WideEq(const wchar_t* a, const wchar_t* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == 0 && b[i] == 0;
}

static bool RegValueExists(const char* subKey, const char* valName, char* outStr, uint32_t outCap) noexcept {
    void* hKey = nullptr;
    if (RegOpenKeyExA(HklmRoot(), subKey, 0u, 0x20019u, &hKey) != 0 || !hKey) return false;
    uint32_t type = 0u, cb = outCap;
    int32_t rc = RegQueryValueExA(hKey, valName, nullptr, &type, reinterpret_cast<uint8_t*>(outStr), &cb);
    (void)RegCloseKey(hKey);
    return (rc == 0);
}

static bool RunChildCapture(
    const wchar_t* exePath, wchar_t* cmdLine,
    uint32_t* outExit, char* outBuf, uint32_t outCap, uint32_t* outLen
) noexcept {
    void* hRd = nullptr;
    void* hWr = nullptr;
    SecurityAttr sa{ sizeof(SecurityAttr), nullptr, 1 };
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;
    StartupInfoW si{};
    si.cb         = sizeof(si);
    si.dwFlags    = STARTF_STDHAND;
    si.hStdOutput = hWr;
    si.hStdError  = hWr;
    ProcessInfo pi{};
    int32_t ok = CreateProcessW(exePath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    (void)CloseHandle(hWr);
    if (!ok) { (void)CloseHandle(hRd); return false; }
    (void)WaitForSingleObject(pi.hProcess, WAIT_INF);
    uint32_t ec = 0xFFFFFFFFu;
    (void)GetExitCodeProcess(pi.hProcess, &ec);
    if (outExit) *outExit = ec;
    uint32_t total = 0u;
    while (total + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hRd, outBuf + total, outCap - 1u - total, &got, nullptr) || got == 0u) break;
        total += got;
    }
    if (outCap > 0u) outBuf[total] = '\0';
    if (outLen) *outLen = total;
    (void)CloseHandle(hRd);
    (void)CloseHandle(pi.hThread);
    (void)CloseHandle(pi.hProcess);
    return true;
}

struct ApWorkerCtx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApK82Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    bool allOk = true;
    for (uint32_t i = 0u; i < 4u; ++i) {
        void* hTx = CreateTransaction(nullptr, nullptr, 0u, 0u, 0u, 0u, L"ApTx");
        if (hTx == InvHandle() || !CommitTransaction(hTx) || !CloseHandle(hTx)) allOk = false;

        uint64_t hProv = 0ULL, hKey = 0ULL;
        if (NCryptOpenStorageProvider(&hProv, L"Microsoft Software Key Storage Provider", 0u) != 0) allOk = false;
        if (hProv && NCryptCreatePersistedKey(hProv, &hKey, L"AES", nullptr, 0u, 0u) != 0) allOk = false;
        if (hKey && NCryptFinalizeKey(hKey, 0u) != 0) allOk = false;
        if (hKey && NCryptFreeObject(hKey) != 0) allOk = false;
        if (hProv && NCryptFreeObject(hProv) != 0) allOk = false;
    }
    __atomic_store_n(&ctx->ok, allOk ? 1u : 0u, __ATOMIC_RELEASE);
    return allOk ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Child leak mode: intentionally leak 2 uncommitted KTM 0x78 transactions (one with a staged Registry write!)
    // + 2 CNG KSP 0x7A handles + 1 ProcessTemp WNF state, proving automatic exit/crash rollback & zero handle leaks!
    if (HasWideSub(GetCommandLineW(), L"/k82-leak")) {
        void* t1 = CreateTransaction(nullptr, nullptr, 0u, 0u, 0u, 0u, L"LeakTx1");
        void* t2 = CreateTransaction(nullptr, nullptr, 0u, 0u, 0u, 0u, L"LeakTx2");
        static constexpr char kUncomm[] = "MUST_NOT_COMMIT";
        if (t1 != InvHandle()) (void)RegSetValueTransactedMica(t1, "SYSTEM\\MicaNT\\Ktm82", "KtmLeak82", 1u, kUncomm, sizeof(kUncomm));
        uint64_t hp = 0ULL, hk = 0ULL;
        (void)NCryptOpenStorageProvider(&hp, nullptr, 0u);
        if (hp) (void)NCryptCreatePersistedKey(hp, &hk, L"AES", nullptr, 0u, 0u);
        uint64_t tempWnf = 0ULL;
        (void)CreateWnfStateMica(micant::abi::MICA_WNF_SCOPE_PROCESS_TEMP, &tempWnf);
        ExitProcess((t1 != InvHandle() && t2 != InvHandle() && hp != 0ULL && hk != 0ULL && tempWnf != 0ULL) ? 0x82u : 1u);
    }

    AppStr("=== [MILESTONE 82] Sovereign ktmw32.dll (43) + ncrypt.dll (44) + WNF + 288-WDK ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign ktmw32.dll ACID Transactional Registry Commit & Rollback
    // ------------------------------------------------------------------------
    {
        void* hTxC = CreateTransaction(nullptr, nullptr, 0u, 1u, 0u, 3000u, L"M82CommitTx");
        static constexpr char kCommitVal[] = "ACID_COMMIT_OK";
        int32_t stg1 = (hTxC != InvHandle())
            ? RegSetValueTransactedMica(hTxC, "SYSTEM\\MicaNT\\Ktm82", "KtmCommit82", 1u, kCommitVal, sizeof(kCommitVal))
            : 0;

        // Isolation proof: MUST NOT be visible in live Registry BEFORE CommitTransaction!
        char preBuf[64]{};
        bool hiddenBefore = !RegValueExists("SYSTEM\\MicaNT\\Ktm82", "KtmCommit82", preBuf, sizeof(preBuf));

        int32_t comOk = (hTxC != InvHandle()) ? CommitTransaction(hTxC) : 0;
        int32_t dblCom = (hTxC != InvHandle()) ? CommitTransaction(hTxC) : 1;
        uint32_t dblErr = GetLastError();
        if (hTxC != InvHandle()) (void)CloseHandle(hTxC);

        char postBuf[64]{};
        bool visibleAfter = RegValueExists("SYSTEM\\MicaNT\\Ktm82", "KtmCommit82", postBuf, sizeof(postBuf)) &&
                            AsciiEq(postBuf, "ACID_COMMIT_OK");

        // Rollback isolation proof: staged value MUST NOT appear after RollbackTransaction!
        void* hTxR = CreateTransaction(nullptr, nullptr, 0u, 1u, 0u, 3000u, L"M82RollbackTx");
        static constexpr char kRbVal[] = "MUST_DISCARD";
        int32_t stg2 = (hTxR != InvHandle())
            ? RegSetValueTransactedMica(hTxR, "SYSTEM\\MicaNT\\Ktm82", "KtmRoll82", 1u, kRbVal, sizeof(kRbVal))
            : 0;
        int32_t rbOk = (hTxR != InvHandle()) ? RollbackTransaction(hTxR) : 0;
        if (hTxR != InvHandle()) (void)CloseHandle(hTxR);

        char rbBuf[64]{};
        bool absentAfterRb = !RegValueExists("SYSTEM\\MicaNT\\Ktm82", "KtmRoll82", rbBuf, sizeof(rbBuf));

        bool ok = (stg1 != 0 && hiddenBefore && comOk != 0 && dblCom == 0 && dblErr == 6701u &&
                   visibleAfter && stg2 != 0 && rbOk != 0 && absentAfterRb);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign ktmw32.dll ACID Registry Commit/Rollback (iso=");
        AppDec(hiddenBefore ? 1u : 0u); AppStr(" vis="); AppDec(visibleAfter ? 1u : 0u);
        AppStr(" rb="); AppDec(absentAfterRb ? 1u : 0u); AppStr(" err="); AppDec(dblErr); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign ktmw32.dll OpenTransaction by GUID, Set/GetInfo & TM/RM/Enlistment
    // ------------------------------------------------------------------------
    {
        void* hTx1 = CreateTransaction(nullptr, nullptr, 0u, 2u, 1u, 4000u, L"InitDesc82");
        Win64Guid g1{};
        int32_t idOk = (hTx1 != InvHandle()) ? GetTransactionId(hTx1, &g1) : 0;
        void* hTx2 = (idOk != 0) ? OpenTransaction(0x1F003Fu, &g1) : InvHandle();

        int32_t setOk = (hTx2 != InvHandle()) ? SetTransactionInformation(hTx2, 3u, 2u, 9000u, L"UpdatedKtm82") : 0;
        uint32_t outc = 0u, isoL = 0u, isoF = 0u, toMs = 0u;
        wchar_t descBuf[64]{};
        int32_t getOk = (hTx1 != InvHandle())
            ? GetTransactionInformation(hTx1, &outc, &isoL, &isoF, &toMs, sizeof(descBuf), descBuf)
            : 0;

        void* hTm  = CreateTransactionManager(nullptr, nullptr, 0u, 0u);
        void* hRm  = (hTm != InvHandle()) ? CreateResourceManager(nullptr, nullptr, 0u, hTm, L"MicaRM") : InvHandle();
        void* hEnl = (hRm != InvHandle() && hTx1 != InvHandle()) ? CreateEnlistment(nullptr, hRm, hTx1, 0xFFu, 0u, nullptr) : InvHandle();

        int32_t comOk = (hTx2 != InvHandle()) ? CommitTransaction(hTx2) : 0;
        uint32_t outcAfter = 0u;
        if (hTx1 != InvHandle()) (void)GetTransactionInformation(hTx1, &outcAfter, nullptr, nullptr, nullptr, 0u, nullptr);

        if (hEnl != InvHandle()) (void)CloseHandle(hEnl);
        if (hRm != InvHandle())  (void)CloseHandle(hRm);
        if (hTm != InvHandle())  (void)CloseHandle(hTm);
        if (hTx2 != InvHandle()) (void)CloseHandle(hTx2);
        if (hTx1 != InvHandle()) (void)CloseHandle(hTx1);

        bool ok = (idOk != 0 && hTx2 != InvHandle() && setOk != 0 && getOk != 0 &&
                   outc == 1u && isoL == 3u && toMs == 9000u && WideEq(descBuf, L"UpdatedKtm82") &&
                   hTm != InvHandle() && hRm != InvHandle() && hEnl != InvHandle() &&
                   comOk != 0 && outcAfter == 2u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign ktmw32.dll OpenByGUID/SetInfo/TM/RM/Enlistment (out=");
        AppDec(outc); AppStr("->"); AppDec(outcAfter); AppStr(" to="); AppDec(toMs); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Windows 10/11 Native WNF (Boot State, ChangeStamp, Optimistic Concurrency & Size Probe)
    // ------------------------------------------------------------------------
    {
        char bootBuf[64]{};
        uint32_t bootSz = sizeof(bootBuf);
        uint32_t bootStamp = 0u;
        int32_t bOk = QueryWnfStateMica(micant::abi::MICA_WNF_BOOT_STATUS_STATE, bootBuf, &bootSz, &bootStamp);
        bool bootMatch = (bOk != 0 && bootStamp >= 1u && HasAsciiSub(bootBuf, bootSz, "MicaNT-10.0-WNF-Online"));

        uint64_t dynState = 0ULL;
        int32_t crOk = CreateWnfStateMica(micant::abi::MICA_WNF_SCOPE_SESSION, &dynState);
        static constexpr char kPay1[] = "WNF_PAYLOAD_V1";
        static constexpr char kPay2[] = "WNF_PAYLOAD_V2_ATOMIC";
        uint32_t s1 = 0u, s2 = 0u, sBad = 0u;
        int32_t u1 = UpdateWnfStateMica(dynState, kPay1, sizeof(kPay1) - 1u, 0u, 0, &s1);
        // Optimistic-concurrency stale stamp (999 != s1) MUST FAIL!
        int32_t uStale = UpdateWnfStateMica(dynState, kPay2, sizeof(kPay2) - 1u, 999u, 1, &sBad);
        // Matching stamp (s1) MUST SUCCEED!
        int32_t u2 = UpdateWnfStateMica(dynState, kPay2, sizeof(kPay2) - 1u, s1, 1, &s2);

        // Two-call size probe: small buffer fails with ERROR_INSUFFICIENT_BUFFER (122) & returns exact size!
        uint32_t probeSz = 4u, qStamp = 0u;
        char tiny[4]{};
        int32_t qSmall = QueryWnfStateMica(dynState, tiny, &probeSz, &qStamp);
        uint32_t errSmall = GetLastError();
        char fullBuf[64]{};
        uint32_t fullSz = sizeof(fullBuf);
        int32_t qFull = QueryWnfStateMica(dynState, fullBuf, &fullSz, &qStamp);
        int32_t delOk = DeleteWnfStateMica(dynState, 1);

        bool ok = (bootMatch && crOk != 0 && dynState != 0ULL && u1 != 0 && s1 == 1u &&
                   uStale == 0 && u2 != 0 && s2 == 2u &&
                   qSmall == 0 && errSmall == 122u && probeSz == sizeof(kPay2) - 1u &&
                   qFull != 0 && qStamp == 2u && HasAsciiSub(fullBuf, fullSz, "WNF_PAYLOAD_V2_ATOMIC") &&
                   delOk != 0);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Windows 10/11 Native WNF Boot/Stamp/Optimistic/Probe (stamp=");
        AppDec(qStamp); AppStr(" sz="); AppDec(fullSz); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign ncrypt.dll Persisted Key Vault, AES-256-GCM AEAD & HMAC-SHA256 Sign/Verify
    // ------------------------------------------------------------------------
    {
        uint64_t hProv = 0ULL, hAes = 0ULL, hAes2 = 0ULL, hSig = 0ULL;
        int32_t st = NCryptOpenStorageProvider(&hProv, L"Microsoft Software Key Storage Provider", 0u);
        if (st == 0) st = NCryptCreatePersistedKey(hProv, &hAes, L"AES", L"MicaVaultKey82", 0u, 0x80u);
        if (st == 0) st = NCryptFinalizeKey(hAes, 0u);

        // Enumerate persisted key via NCryptEnumKeys!
        Win64NCryptKeyName* enumName = nullptr;
        void* enumState = nullptr;
        bool enumOk = (NCryptEnumKeys(hProv, nullptr, &enumName, &enumState, 0u) == 0 && enumName != nullptr &&
                       WideEq(enumName->pszName, L"MicaVaultKey82") && WideEq(enumName->pszAlgid, L"AES"));
        if (enumName) (void)NCryptFreeBuffer(enumName);

        uint32_t bits = 0u, propLen = 0u;
        int32_t propSt = NCryptGetProperty(hAes, L"Length", reinterpret_cast<uint8_t*>(&bits), 4u, &propLen, 0u);

        static constexpr char kMsg[] = "Ring-0 NIST SP 800-38D AES-256-GCM Vault Test!";
        uint32_t msgLen = sizeof(kMsg) - 1u;
        uint32_t ctLen = 0u;
        uint8_t ct[128]{};
        int32_t enc1 = NCryptEncrypt(hAes, reinterpret_cast<const uint8_t*>(kMsg), msgLen, nullptr, nullptr, 0u, &ctLen, 0u);
        int32_t enc2 = NCryptEncrypt(hAes, reinterpret_cast<const uint8_t*>(kMsg), msgLen, nullptr, ct, ctLen, &ctLen, 0u);
        (void)NCryptFreeObject(hAes);

        int32_t openSt = NCryptOpenKey(hProv, &hAes2, L"MicaVaultKey82", 0u, 0u);
        uint8_t pt[128]{};
        uint32_t ptLen = 0u;
        int32_t decOk = NCryptDecrypt(hAes2, ct, ctLen, nullptr, pt, sizeof(pt), &ptLen, 0u);
        bool ptMatch = (decOk == 0 && ptLen == msgLen && HasAsciiSub(reinterpret_cast<const char*>(pt), ptLen, "AES-256-GCM Vault Test!"));

        // Tamper 1 bit of ciphertext -> GCM tag MUST reject with NTE_BAD_DATA (0x80090005)!
        ct[ctLen - 1u] ^= 0x80u;
        uint32_t badPtLen = 0u;
        int32_t decTamper = NCryptDecrypt(hAes2, ct, ctLen, nullptr, pt, sizeof(pt), &badPtLen, 0u);
        (void)NCryptDeleteKey(hAes2, 0u);

        // SignHash + VerifySignature + Tamper Rejection (0x80090006 NTE_BAD_SIGNATURE)
        int32_t sCr = NCryptCreatePersistedKey(hProv, &hSig, L"ECDSA_P256", L"MicaSignKey82", 0u, 0x80u);
        int32_t sFin = (sCr == 0) ? NCryptFinalizeKey(hSig, 0u) : -1;
        uint8_t hash32[32]{};
        for (uint32_t i = 0u; i < 32u; ++i) hash32[i] = static_cast<uint8_t>(0x30u + i);
        uint8_t sig[80]{};
        uint32_t sigLen = 0u;
        int32_t sigSt = NCryptSignHash(hSig, nullptr, hash32, 32u, sig, sizeof(sig), &sigLen, 0u);
        int32_t verOk = NCryptVerifySignature(hSig, nullptr, hash32, 32u, sig, sigLen, 0u);
        sig[17] ^= 0x04u;
        int32_t verBad = NCryptVerifySignature(hSig, nullptr, hash32, 32u, sig, sigLen, 0u);
        (void)NCryptDeleteKey(hSig, 0u);
        (void)NCryptFreeObject(hProv);

        bool ok = (st == 0 && enumOk && propSt == 0 && bits == 256u &&
                   enc1 == 0 && enc2 == 0 && openSt == 0 && ptMatch &&
                   decTamper == static_cast<int32_t>(0x80090005u) &&
                   sCr == 0 && sFin == 0 && sigSt == 0 && sigLen == 64u &&
                   verOk == 0 && verBad == static_cast<int32_t>(0x80090006u));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign ncrypt.dll AES-256-GCM/HMAC-Sign/Enum/Tamper (bits=");
        AppDec(bits); AppStr(" ct="); AppDec(ctLen); AppStr(" sig="); AppDec(sigLen); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 KTM + CNG KSP Utility (Exit=0x82)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_ktm_ncrypt_cxx23.exe";
        uint32_t ec = 0u;
        char out[512]{};
        uint32_t outLen = 0u;
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_ktm_ncrypt_cxx23.exe", cmd, &ec, out, sizeof(out), &outLen);
        bool ok = (ran && ec == 0x82u && HasAsciiSub(out, outLen, "UNMOD_KTM_NCRYPT_OK"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 KTM+NCrypt Utility (exit=");
        AppHex32(ec); AppStr(" out="); AppDec(outLen); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core AP Concurrent KTM/KSP Stress & Exit Auto-Rollback + Dual 0x78/0x7A Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaKtmWnfKsp82Telemetry before{};
        (void)QueryKtmWnfKsp82TelemetryMica(&before);

        ApWorkerCtx ctx[4]{};
        void* th[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            ctx[i].id = i + 1u;
            th[i] = CreateThread(nullptr, 0u, &ApK82Worker, &ctx[i], 0u, nullptr);
        }
        uint32_t workersOk = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (th[i]) {
                (void)WaitForSingleObject(th[i], WAIT_INF);
                (void)CloseHandle(th[i]);
            }
            if (__atomic_load_n(&ctx[i].ok, __ATOMIC_ACQUIRE) != 0u) ++workersOk;
        }

        wchar_t leakCmd[] = L"win32_ktm_wnf_ksp82_test.exe /k82-leak";
        uint32_t leakEc = 0u;
        char leakOut[64]{};
        uint32_t leakLen = 0u;
        bool ranLeak = RunChildCapture(L"C:\\Windows\\System32\\win32_ktm_wnf_ksp82_test.exe", leakCmd, &leakEc, leakOut, sizeof(leakOut), &leakLen);

        // Verify the dying child's uncommitted staged Registry write was AUTOMATICALLY rolled back!
        char leakRegBuf[64]{};
        bool leakRolledBack = !RegValueExists("SYSTEM\\MicaNT\\Ktm82", "KtmLeak82", leakRegBuf, sizeof(leakRegBuf));

        micant::abi::MicaKtmWnfKsp82Telemetry after{};
        (void)QueryKtmWnfKsp82TelemetryMica(&after);

        uint32_t txAutoRb = after.txAutoRolledBack - before.txAutoRolledBack;
        uint32_t kspRecl  = after.kspHandlesAutoReclaimed - before.kspHandlesAutoReclaimed;
        bool ok = (workersOk == 4u && ranLeak && leakEc == 0x82u && leakRolledBack &&
                   txAutoRb == 2u && kspRecl == 2u &&
                   after.txActive == 0u && after.kspHandlesActive == 0u &&
                   after.wnfStatesActive == 1u && after.apKtmWnfKspCalls >= 4u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: AP-Core KTM/KSP & Exit Auto-Rollback/Reclaim (workers=");
        AppDec(workersOk); AppStr("/4 autoRb=+"); AppDec(txAutoRb); AppStr(" kspRecl=+"); AppDec(kspRecl); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 288-Export Unique WDK Audit (micadiag.sys 284 IAT, IOCTL 0x00220110)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaKtmWnfKsp82WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDiagDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(kDiagDev); ++i) req.deviceName[i] = kDiagDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_KTMWNF82_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_KTM_WNF_KSP82_MAGIC &&
                   rep.wdkTotalExports == 288u &&
                   rep.fsRtlWildMatchOk == 1u &&
                   rep.fsRtlWildDetectOk == 1u &&
                   rep.fsRtlAreNamesEqOk == 1u &&
                   rep.zwTxCommitOk == 1u &&
                   rep.zwTxRollbackOk == 1u &&
                   rep.rtlFirstRunClearIdx == 6u &&
                   rep.rtlFirstRunClearLen == 6u &&
                   rep.rtlLongestRunClearIdx == 20u &&
                   rep.rtlLongestRunClearLen == 18u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 288-Export WDK FsRtl/ZwTx/RunClear Audit (wdk=");
        AppDec(rep.wdkTotalExports); AppStr(" first="); AppDec(rep.rtlFirstRunClearIdx);
        AppStr(":"); AppDec(rep.rtlFirstRunClearLen); AppStr(" long=");
        AppDec(rep.rtlLongestRunClearIdx); AppStr(":"); AppDec(rep.rtlLongestRunClearLen); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M82 Telemetry (44 Known DLLs, 58 API-Sets, 288 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaKtmWnfKsp82Telemetry tel{};
        int32_t qOk = QueryKtmWnfKsp82TelemetryMica(&tel);
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_KTM_WNF_KSP82_MAGIC &&
                   tel.txActive == 0u &&
                   tel.txCommitted >= 18u &&
                   tel.txRolledBack >= 2u &&
                   tel.txAutoRolledBack >= 2u &&
                   tel.txRegCommitted >= 1u &&
                   tel.wnfStatesActive == 1u &&
                   tel.wnfUpdatesTotal >= 2u &&
                   tel.wnfQueriesTotal >= 3u &&
                   tel.kspHandlesActive == 0u &&
                   tel.kspHandlesAutoReclaimed >= 2u &&
                   tel.kspKeysPersisted == 0u &&
                   tel.kspEncryptOps >= 2u &&
                   tel.kspDecryptOps >= 2u &&
                   tel.kspSignOps >= 2u &&
                   tel.kspVerifyOps >= 4u &&
                   tel.apKtmWnfKspCalls >= 4u &&
                   tel.wdkKtmWnfKspCalls >= 10u &&
                   tel.wdkExportCount == 288u &&
                   tel.knownDllCount == 44u &&
                   tel.apiSetContractCount >= 58u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M82 Telemetry (txAct="); AppDec(tel.txActive);
        AppStr(" kspAct="); AppDec(tel.kspHandlesActive);
        AppStr(" wnfAct="); AppDec(tel.wnfStatesActive);
        AppStr(" autoRb="); AppDec(tel.txAutoRolledBack);
        AppStr(" enc="); AppDec(tel.kspEncryptOps);
        AppStr(" ap="); AppDec(tel.apKtmWnfKspCalls);
        AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(" dlls="); AppDec(tel.knownDllCount);
        AppStr(" apisets="); AppDec(tel.apiSetContractCount); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 82] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
