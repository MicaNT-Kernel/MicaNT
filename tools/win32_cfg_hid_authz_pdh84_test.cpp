/**
 * @file win32_cfg_hid_authz_pdh84_test.cpp
 * @brief Milestone 84 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        LANDMARK 50 Sovereign Known System32 DLLs:
 *          - cfgmgr32.dll (47th): Rooted PnP DevNode Tree, Status, Multi-SZ ID List & Properties
 *          - hid.dll      (48th): USB HID GUID, Attributes, Wide Strings & Preparsed Capabilities
 *          - authz.dll    (49th): Resource Manager, SID/Token Client Context & Binary NT DACL Allow/Deny
 *          - pdh.dll      (50th): Live Hardware Performance Counters (PFN RAM, SMP CPU, Processes, Uptime)
 *        Unmodified Retail C++23 4-DLL Utility (Exit=0x84),
 *        4-Core AP Concurrency & Dual 0x82/0x84 Exit Auto-Reclaim,
 *        Landmark 304-Export Unique WDK Audit (micadiag.sys Landmark 300 IAT, IOCTL 0x00220118),
 *        and Zero-Leak M84 Ring-0 Telemetry (50 Known DLLs, 65 API-Sets, 304 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/cfg_hid_authz_pdh84.hpp"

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

struct TestGuid { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };
struct TestHiddAttrs { uint32_t Size; uint16_t VendorID; uint16_t ProductID; uint16_t VersionNumber; };
struct TestHidpCaps {
    uint16_t Usage; uint16_t UsagePage;
    uint16_t InputReportByteLength; uint16_t OutputReportByteLength; uint16_t FeatureReportByteLength;
    uint16_t Reserved[17];
    uint16_t NumberLinkCollectionNodes;
    uint16_t NumberInputButtonCaps; uint16_t NumberInputValueCaps; uint16_t NumberInputDataIndices;
    uint16_t NumberOutputButtonCaps; uint16_t NumberOutputValueCaps; uint16_t NumberOutputDataIndices;
    uint16_t NumberFeatureButtonCaps; uint16_t NumberFeatureValueCaps; uint16_t NumberFeatureDataIndices;
};
static_assert(sizeof(TestHidpCaps) == 64u);

struct TestAuthzReq {
    uint32_t DesiredAccess; uint32_t Pad0;
    void* PrincipalSelfSid; void* ObjectTypeList;
    uint32_t ObjectTypeListLength; uint32_t Pad1;
    void* OptionalArguments;
};
struct TestAuthzRep {
    uint32_t ResultListLength; uint32_t Pad0;
    uint32_t* GrantedAccessMask; uint32_t* SaclEvaluationResults; uint32_t* Error;
};
struct TestPdhFmtVal {
    uint32_t CStatus; uint32_t Pad0;
    union { int32_t longValue; double doubleValue; int64_t largeValue; uint64_t raw64; };
};

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll imports
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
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
__declspec(dllimport) int32_t  QueryCfgHidAuthzPdh84TelemetryMica(micant::abi::MicaCfgHidAuthzPdh84Telemetry* outTel) noexcept;

// Sovereign cfgmgr32.dll (47th Known DLL)
__declspec(dllimport) uint16_t CM_Get_Version() noexcept;
__declspec(dllimport) uint32_t CM_Locate_DevNodeW(uint32_t* pdnDevInst, const wchar_t* pDeviceID, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_Child(uint32_t* pdnDevInst, uint32_t dnDevInst, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_Sibling(uint32_t* pdnDevInst, uint32_t dnDevInst, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_Parent(uint32_t* pdnDevInst, uint32_t dnDevInst, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_DevNode_Status(uint32_t* pulStatus, uint32_t* pulProblem, uint32_t dnDevInst, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_Device_ID_Size(uint32_t* pulLen, uint32_t dnDevInst, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_Device_IDW(uint32_t dnDevInst, wchar_t* buf, uint32_t bufChars, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_Device_ID_List_SizeW(uint32_t* pulLen, const wchar_t* filter, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_Device_ID_ListW(const wchar_t* filter, wchar_t* buf, uint32_t bufChars, uint32_t ulFlags) noexcept;
__declspec(dllimport) uint32_t CM_Get_DevNode_Registry_PropertyW(
    uint32_t dnDevInst, uint32_t ulProp, uint32_t* pulType, void* buf, uint32_t* pulLenBytes, uint32_t ulFlags
) noexcept;

// Sovereign hid.dll (48th Known DLL)
__declspec(dllimport) void    HidD_GetHidGuid(TestGuid* hidGuid) noexcept;
__declspec(dllimport) uint8_t HidD_GetAttributes(void* hDev, TestHiddAttrs* attrs) noexcept;
__declspec(dllimport) uint8_t HidD_GetManufacturerString(void* hDev, void* buf, uint32_t bufBytes) noexcept;
__declspec(dllimport) uint8_t HidD_GetProductString(void* hDev, void* buf, uint32_t bufBytes) noexcept;
__declspec(dllimport) uint8_t HidD_GetSerialNumberString(void* hDev, void* buf, uint32_t bufBytes) noexcept;
__declspec(dllimport) uint8_t HidD_GetPreparsedData(void* hDev, void** ppd) noexcept;
__declspec(dllimport) uint8_t HidD_FreePreparsedData(void* ppd) noexcept;
__declspec(dllimport) int32_t HidP_GetCaps(void* ppd, TestHidpCaps* caps) noexcept;
__declspec(dllimport) int32_t HidP_GetButtonCaps(uint32_t rt, void* bc, uint16_t* len, void* ppd) noexcept;
__declspec(dllimport) int32_t HidP_GetValueCaps(uint32_t rt, void* vc, uint16_t* len, void* ppd) noexcept;

// Sovereign authz.dll (49th Known DLL)
__declspec(dllimport) int32_t AuthzInitializeResourceManager(
    uint32_t flags, void* p1, void* p2, void* p3, const wchar_t* name, void** phRm
) noexcept;
__declspec(dllimport) int32_t AuthzFreeResourceManager(void* hRm) noexcept;
__declspec(dllimport) int32_t AuthzInitializeContextFromSid(
    uint32_t flags, const void* sid, void* hRm, const int64_t* exp, uint64_t luid, void* grp, void** phCtx
) noexcept;
__declspec(dllimport) int32_t AuthzInitializeContextFromToken(
    uint32_t flags, void* tok, void* hRm, const int64_t* exp, uint64_t luid, void* grp, void** phCtx
) noexcept;
__declspec(dllimport) int32_t AuthzFreeContext(void* hCtx) noexcept;
__declspec(dllimport) int32_t AuthzAccessCheck(
    uint32_t flags, void* hCtx, const TestAuthzReq* req, void* hAudit,
    const void* pSd, const void* const* optSd, uint32_t optCnt, TestAuthzRep* rep, void** phRes
) noexcept;

// Sovereign pdh.dll (LANDMARK 50th Known DLL!)
__declspec(dllimport) uint32_t PdhOpenQueryW(const wchar_t* ds, uintptr_t ud, void** phQ) noexcept;
__declspec(dllimport) uint32_t PdhCloseQuery(void* hQ) noexcept;
__declspec(dllimport) uint32_t PdhAddEnglishCounterW(void* hQ, const wchar_t* path, uintptr_t ud, void** phC) noexcept;
__declspec(dllimport) uint32_t PdhRemoveCounter(void* hC) noexcept;
__declspec(dllimport) uint32_t PdhCollectQueryData(void* hQ) noexcept;
__declspec(dllimport) uint32_t PdhGetFormattedCounterValue(void* hC, uint32_t fmt, uint32_t* pType, TestPdhFmtVal* pVal) noexcept;
__declspec(dllimport) uint32_t PdhValidatePathW(const wchar_t* path) noexcept;
__declspec(dllimport) uint32_t PdhLookupPerfNameByIndexW(const wchar_t* mach, uint32_t idx, wchar_t* buf, uint32_t* pChars) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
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
    int32_t ok = CreateProcessW(appPath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    (void)CloseHandle(hWr);
    if (!ok) {
        (void)CloseHandle(hRd);
        return false;
    }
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

static void AppendBinaryAce(
    uint8_t* aclBuf, uint32_t& off, uint8_t aceType, uint32_t mask, const uint8_t* sid, uint32_t sidLen
) noexcept {
    micant::abi::MicaAceHeader ah{ aceType, 0u, static_cast<uint16_t>(8u + sidLen) };
    memcpy(aclBuf + off, &ah, sizeof(ah));
    memcpy(aclBuf + off + 4u, &mask, sizeof(mask));
    memcpy(aclBuf + off + 8u, sid, sidLen);
    off += 8u + sidLen;
}

struct ApWorker84Ctx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApM84Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorker84Ctx*>(param);
    static constexpr uint8_t kSidAdm[16] = { 1, 2, 0,0,0,0,0,5, 32,0,0,0, 0x20,0x02,0,0 };
    bool good = true;
    for (uint32_t iter = 0u; iter < 3u && good; ++iter) {
        uint32_t root = 0u;
        if (CM_Locate_DevNodeW(&root, nullptr, 0u) != micant::abi::MICA_CR_SUCCESS || root != 1u) good = false;

        TestHiddAttrs at{};
        at.Size = sizeof(at);
        if (!HidD_GetAttributes(reinterpret_cast<void*>(static_cast<uintptr_t>(1u + (ctx->id & 1u))), &at) ||
            at.VendorID != 0x0627u) good = false;

        void* hRm = nullptr;
        void* hCtx = nullptr;
        if (!AuthzInitializeResourceManager(1u, nullptr, nullptr, nullptr, L"ApRm84", &hRm) || !hRm) good = false;
        if (good && (!AuthzInitializeContextFromSid(0u, kSidAdm, hRm, nullptr, 0ULL, nullptr, &hCtx) || !hCtx)) good = false;
        if (hCtx) (void)AuthzFreeContext(hCtx);
        if (hRm)  (void)AuthzFreeResourceManager(hRm);

        void* hQ = nullptr;
        void* hC = nullptr;
        if (PdhOpenQueryW(nullptr, 0u, &hQ) != 0u || !hQ) good = false;
        if (good && PdhAddEnglishCounterW(hQ, L"\\Memory\\Available MBytes", 0u, &hC) != 0u) good = false;
        if (good && PdhCollectQueryData(hQ) != 0u) good = false;
        if (hQ) (void)PdhCloseQuery(hQ);
    }
    __atomic_store_n(&ctx->ok, good ? 1u : 0u, __ATOMIC_RELEASE);
    return good ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Leak-reclamation child mode: leaks 1 Authz RM + 1 Authz Ctx (0x82) and 2 PDH Queries + 2 Counters (0x84)!
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && ContainsWide(cmdLine, L"/m84-leak")) {
        static constexpr uint8_t kSidAdm[16] = { 1, 2, 0,0,0,0,0,5, 32,0,0,0, 0x20,0x02,0,0 };
        void* hRm = nullptr;
        void* hCtx = nullptr;
        (void)AuthzInitializeResourceManager(1u, nullptr, nullptr, nullptr, L"LeakRm84", &hRm);
        if (hRm) (void)AuthzInitializeContextFromSid(0u, kSidAdm, hRm, nullptr, 0ULL, nullptr, &hCtx);
        void* hQ1 = nullptr; void* hC1 = nullptr;
        void* hQ2 = nullptr; void* hC2 = nullptr;
        (void)PdhOpenQueryW(nullptr, 0u, &hQ1);
        if (hQ1) (void)PdhAddEnglishCounterW(hQ1, L"\\Memory\\Available MBytes", 0u, &hC1);
        (void)PdhOpenQueryW(nullptr, 0u, &hQ2);
        if (hQ2) (void)PdhAddEnglishCounterW(hQ2, L"\\System\\Processes", 0u, &hC2);
        ExitProcess(0x84u);
    }

    AppStr("=== [MILESTONE 84] LANDMARK 50 Known DLLs (cfgmgr32/hid/authz/pdh) + 65 API-Sets + Landmark 304-WDK Suite ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign cfgmgr32.dll (47th Known DLL) PnP DevNode Tree & Properties
    // ------------------------------------------------------------------------
    {
        uint16_t ver = CM_Get_Version();
        uint32_t root = 0u, acpi = 0u, pci = 0u, child = 0u, xhci = 0u, kbd = 0u, tab = 0u, par = 0u;
        uint32_t cr1 = CM_Locate_DevNodeW(&root, nullptr, 0u);
        uint32_t cr2 = CM_Get_Child(&acpi, root, 0u);
        uint32_t cr3 = CM_Get_Child(&pci, acpi, 0u);
        uint32_t pciSibCount = 0u;
        if (CM_Get_Child(&child, pci, 0u) == micant::abi::MICA_CR_SUCCESS) {
            uint32_t cur = child;
            while (cur != 0u && pciSibCount < 16u) {
                ++pciSibCount;
                xhci = cur; // Last PCI sibling is xHCI (devInst 8)
                uint32_t nxt = 0u;
                if (CM_Get_Sibling(&nxt, cur, 0u) != micant::abi::MICA_CR_SUCCESS) break;
                cur = nxt;
            }
        }
        uint32_t crKbd = CM_Get_Child(&kbd, xhci, 0u);
        uint32_t crTab = CM_Get_Sibling(&tab, kbd, 0u);
        uint32_t crPar = CM_Get_Parent(&par, tab, 0u);

        uint32_t st = 0u, prob = 99u;
        uint32_t crSt  = CM_Get_DevNode_Status(&st, &prob, kbd, 0u);
        uint32_t idSz  = 0u;
        wchar_t  idBuf[96]{};
        uint32_t crIdS = CM_Get_Device_ID_Size(&idSz, kbd, 0u);
        uint32_t crId  = CM_Get_Device_IDW(kbd, idBuf, 96u, 0u);

        uint32_t listSz = 0u;
        wchar_t  hidList[256]{};
        uint32_t crLS  = CM_Get_Device_ID_List_SizeW(&listSz, L"HID\\", 0u);
        uint32_t crL   = CM_Get_Device_ID_ListW(L"HID\\", hidList, 256u, 0u);
        uint32_t hidEntries = 0u;
        for (size_t i = 0u; i < 255u && hidList[i] != 0;) {
            ++hidEntries;
            while (i < 255u && hidList[i] != 0) ++i;
            ++i;
        }

        wchar_t desc[96]{};
        uint32_t descLen = sizeof(desc), regType = 0u;
        uint32_t crProp = CM_Get_DevNode_Registry_PropertyW(kbd, 1u, &regType, desc, &descLen, 0u);
        uint32_t badCr  = CM_Get_DevNode_Status(&st, &prob, 999u, 0u); // Must return CR_INVALID_DEVNODE (5)

        bool ok = (ver == 0x0400u && cr1 == 0u && root == 1u && cr2 == 0u && cr3 == 0u &&
                   pciSibCount == 5u && crKbd == 0u && crTab == 0u && crPar == 0u && par == xhci &&
                   crSt == 0u && prob == 0u && crIdS == 0u && idSz > 15u && crId == 0u &&
                   ContainsWide(idBuf, L"HID\\VID_0627") &&
                   crLS == 0u && crL == 0u && hidEntries == 2u &&
                   crProp == 0u && ContainsWide(desc, L"Keyboard") &&
                   badCr == micant::abi::MICA_CR_INVALID_DEVNODE);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign cfgmgr32.dll (47th) PnP DevNode Tree (pciDevs=");
        AppDec(pciSibCount); AppStr(" hidList="); AppDec(hidEntries); AppStr(" idLen="); AppDec(idSz); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign hid.dll (48th Known DLL) USB HID Attributes, Strings & Caps
    // ------------------------------------------------------------------------
    {
        TestGuid g{};
        HidD_GetHidGuid(&g);
        void* hKbd = reinterpret_cast<void*>(static_cast<uintptr_t>(1u));
        void* hTab = reinterpret_cast<void*>(static_cast<uintptr_t>(2u));

        TestHiddAttrs ak{}, at{};
        ak.Size = sizeof(ak); at.Size = sizeof(at);
        uint8_t okAk = HidD_GetAttributes(hKbd, &ak);
        uint8_t okAt = HidD_GetAttributes(hTab, &at);

        wchar_t mfg[64]{}, prodK[64]{}, serT[64]{};
        uint8_t okM = HidD_GetManufacturerString(hKbd, mfg, sizeof(mfg));
        uint8_t okP = HidD_GetProductString(hKbd, prodK, sizeof(prodK));
        uint8_t okS = HidD_GetSerialNumberString(hTab, serT, sizeof(serT));

        void* ppdK = nullptr; void* ppdT = nullptr;
        TestHidpCaps ck{}, ct{};
        uint16_t bLen = 8u, vLen = 8u;
        uint8_t okPK = HidD_GetPreparsedData(hKbd, &ppdK);
        uint8_t okPT = HidD_GetPreparsedData(hTab, &ppdT);
        int32_t stCK = ppdK ? HidP_GetCaps(ppdK, &ck) : -1;
        int32_t stCT = ppdT ? HidP_GetCaps(ppdT, &ct) : -1;
        int32_t stBC = ppdK ? HidP_GetButtonCaps(0u, nullptr, &bLen, ppdK) : -1;
        int32_t stVC = ppdT ? HidP_GetValueCaps(0u, nullptr, &vLen, ppdT) : -1;
        uint8_t fK   = ppdK ? HidD_FreePreparsedData(ppdK) : 0u;
        uint8_t fT   = ppdT ? HidD_FreePreparsedData(ppdT) : 0u;

        bool ok = (g.d1 == 0x4D1E55B2u && g.d2 == 0xF16Fu && g.d3 == 0x11CFu && g.d4[7] == 0x30u &&
                   okAk == 1u && ak.VendorID == 0x0627u && ak.ProductID == 0x0001u && ak.VersionNumber == 0x0100u &&
                   okAt == 1u && at.VendorID == 0x0627u && at.ProductID == 0x0002u &&
                   okM == 1u && ContainsWide(mfg, L"MicaNT") &&
                   okP == 1u && ContainsWide(prodK, L"Keyboard") &&
                   okS == 1u && ContainsWide(serT, L"MICANT-HID-TAB") &&
                   okPK == 1u && okPT == 1u &&
                   stCK == static_cast<int32_t>(micant::abi::MICA_HIDP_STATUS_SUCCESS) &&
                   stCT == static_cast<int32_t>(micant::abi::MICA_HIDP_STATUS_SUCCESS) &&
                   ck.UsagePage == 1u && ck.Usage == 6u && ck.InputReportByteLength == 9u &&
                   ct.UsagePage == 1u && ct.Usage == 2u && ct.InputReportByteLength == 7u &&
                   stBC == static_cast<int32_t>(micant::abi::MICA_HIDP_STATUS_SUCCESS) &&
                   stVC == static_cast<int32_t>(micant::abi::MICA_HIDP_STATUS_SUCCESS) &&
                   fK == 1u && fT == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign hid.dll (48th) USB HID Attrs, Strings & Caps (kbdIn=");
        AppDec(ck.InputReportByteLength); AppStr(" tabIn="); AppDec(ct.InputReportByteLength);
        AppStr(" vid=0x"); AppHex32(ak.VendorID); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign authz.dll (49th Known DLL) Live Binary NT DACL Evaluation
    // ------------------------------------------------------------------------
    {
        static constexpr uint8_t kSidAdmins[16]   = { 1, 2, 0,0,0,0,0,5, 32,0,0,0, 0x20,0x02,0,0 };
        static constexpr uint8_t kSidGuest[12]    = { 1, 1, 0,0,0,0,0,5, 0xE7,0x03,0,0 };
        static constexpr uint8_t kSidEveryone[12] = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 };

        void* hRm = nullptr;
        int32_t okRm = AuthzInitializeResourceManager(1u, nullptr, nullptr, nullptr, L"M84TestRM", &hRm);
        void* hAdm = nullptr; void* hGst = nullptr; void* hTok = nullptr;
        int32_t okA = (okRm && hRm) ? AuthzInitializeContextFromSid(0u, kSidAdmins, hRm, nullptr, 0ULL, nullptr, &hAdm) : 0;
        int32_t okG = (okRm && hRm) ? AuthzInitializeContextFromSid(0u, kSidGuest,  hRm, nullptr, 0ULL, nullptr, &hGst) : 0;
        int32_t okT = (okRm && hRm) ? AuthzInitializeContextFromToken(0u, nullptr,  hRm, nullptr, 0ULL, nullptr, &hTok) : 0;

        alignas(8) uint8_t aclBuf[128]{};
        uint32_t off = sizeof(micant::abi::MicaAclHeader);
        AppendBinaryAce(aclBuf, off, micant::abi::MICA_M84_ACCESS_DENIED_ACE_TYPE,  0x00000002u, kSidGuest,    sizeof(kSidGuest));
        AppendBinaryAce(aclBuf, off, micant::abi::MICA_M84_ACCESS_ALLOWED_ACE_TYPE, 0x001F01FFu, kSidAdmins,   sizeof(kSidAdmins));
        AppendBinaryAce(aclBuf, off, micant::abi::MICA_M84_ACCESS_ALLOWED_ACE_TYPE, 0x00000001u, kSidEveryone, sizeof(kSidEveryone));
        auto* ah = reinterpret_cast<micant::abi::MicaAclHeader*>(aclBuf);
        ah->aclRevision = micant::abi::MICA_M84_ACL_REVISION;
        ah->aclSize     = static_cast<uint16_t>(sizeof(aclBuf));
        ah->aceCount    = 3u;

        micant::abi::MicaSecurityDescriptor64 sd{};
        sd.revision = micant::abi::MICA_M84_SD_REVISION;
        sd.control  = micant::abi::MICA_M84_SE_DACL_PRESENT;
        sd.dacl     = aclBuf;

        auto chk = [&](void* ctx, uint32_t des, const void* pSd, uint32_t& gr, uint32_t& er) -> int32_t {
            TestAuthzReq r{}; r.DesiredAccess = des;
            TestAuthzRep p{}; p.ResultListLength = 1u; p.GrantedAccessMask = &gr; p.Error = &er;
            return AuthzAccessCheck(0u, ctx, &r, nullptr, pSd, nullptr, 0u, &p, nullptr);
        };

        uint32_t g1 = 0u, e1 = 99u, g2 = 0u, e2 = 99u, g3 = 99u, e3 = 0u, g4 = 0u, e4 = 99u;
        int32_t c1 = hAdm ? chk(hAdm, 0x001F01FFu, &sd, g1, e1) : 0;
        int32_t c2 = hGst ? chk(hGst, 0x00000001u, &sd, g2, e2) : 0;
        int32_t c3 = hGst ? chk(hGst, 0x00000002u, &sd, g3, e3) : 0;
        int32_t c4 = hTok ? chk(hTok, 0x02000000u, nullptr, g4, e4) : 0; // NULL DACL -> MAXIMUM_ALLOWED

        int32_t f1 = hTok ? AuthzFreeContext(hTok) : 0;
        int32_t f2 = hGst ? AuthzFreeContext(hGst) : 0;
        int32_t f3 = hAdm ? AuthzFreeContext(hAdm) : 0;
        int32_t f4 = hRm  ? AuthzFreeResourceManager(hRm) : 0;

        bool ok = (okRm == 1 && okA == 1 && okG == 1 && okT == 1 &&
                   c1 == 1 && e1 == 0u && g1 == 0x001F01FFu &&
                   c2 == 1 && e2 == 0u && g2 == 0x00000001u &&
                   c3 == 1 && e3 == 5u && g3 == 0u &&
                   c4 == 1 && e4 == 0u && g4 == 0x001F01FFu &&
                   f1 == 1 && f2 == 1 && f3 == 1 && f4 == 1);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign authz.dll (49th) Binary NT DACL Allow/Deny (admErr=");
        AppDec(e1); AppStr(" gstRd="); AppDec(e2); AppStr(" gstWr="); AppDec(e3);
        AppStr(" maxMask=0x"); AppHex32(g4); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign pdh.dll (LANDMARK 50th Known DLL!) Live Bare-Metal Counters
    // ------------------------------------------------------------------------
    {
        uint32_t vOk  = PdhValidatePathW(L"\\Memory\\Available MBytes");
        uint32_t vBad = PdhValidatePathW(L"\\BogusObject\\NoSuchCounter");
        wchar_t perfName[32]{};
        uint32_t perfChars = 32u;
        uint32_t lOk = PdhLookupPerfNameByIndexW(nullptr, 4u, perfName, &perfChars);

        void* hQ = nullptr;
        void* cMem = nullptr; void* cCpu = nullptr; void* cProcs = nullptr; void* cUp = nullptr;
        uint32_t sOpen = PdhOpenQueryW(nullptr, 0u, &hQ);
        uint32_t sA1 = (sOpen == 0u) ? PdhAddEnglishCounterW(hQ, L"\\Memory\\Available MBytes", 0u, &cMem) : 1u;
        uint32_t sA2 = (sOpen == 0u) ? PdhAddEnglishCounterW(hQ, L"\\Processor(_Total)\\% Processor Time", 0u, &cCpu) : 1u;
        uint32_t sA3 = (sOpen == 0u) ? PdhAddEnglishCounterW(hQ, L"\\System\\Processes", 0u, &cProcs) : 1u;
        uint32_t sA4 = (sOpen == 0u) ? PdhAddEnglishCounterW(hQ, L"\\System\\System Up Time", 0u, &cUp) : 1u;
        uint32_t sCol = (sOpen == 0u) ? PdhCollectQueryData(hQ) : 1u;

        TestPdhFmtVal fvMem{}, fvCpu{}, fvProcs{}, fvUp{};
        uint32_t sG1 = cMem   ? PdhGetFormattedCounterValue(cMem,   micant::abi::MICA_PDH_FMT_LARGE,  nullptr, &fvMem)   : 1u;
        uint32_t sG2 = cCpu   ? PdhGetFormattedCounterValue(cCpu,   micant::abi::MICA_PDH_FMT_DOUBLE, nullptr, &fvCpu)   : 1u;
        uint32_t sG3 = cProcs ? PdhGetFormattedCounterValue(cProcs, micant::abi::MICA_PDH_FMT_LONG,   nullptr, &fvProcs) : 1u;
        uint32_t sG4 = cUp    ? PdhGetFormattedCounterValue(cUp,    micant::abi::MICA_PDH_FMT_LARGE,  nullptr, &fvUp)    : 1u;

        uint32_t sRem = cUp ? PdhRemoveCounter(cUp) : 1u;
        uint32_t sCl  = hQ  ? PdhCloseQuery(hQ)     : 1u;

        // Verify CPU double bits are valid positive IEEE-754 (e.g. 13.5 -> 0x402B000000000000)
        bool cpuDoubleOk = (fvCpu.raw64 >= 0x4020000000000000ULL && fvCpu.raw64 <= 0x4050000000000000ULL);
        bool ok = (vOk == 0u && vBad != 0u && lOk == 0u && ContainsWide(perfName, L"Memory") &&
                   sOpen == 0u && sA1 == 0u && sA2 == 0u && sA3 == 0u && sA4 == 0u && sCol == 0u &&
                   sG1 == 0u && fvMem.largeValue >= 2000 &&
                   sG2 == 0u && cpuDoubleOk &&
                   sG3 == 0u && fvProcs.longValue >= 3 &&
                   sG4 == 0u && fvUp.largeValue >= 0 &&
                   sRem == 0u && sCl == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign pdh.dll (LANDMARK 50th!) Live Hardware Counters (availMB=");
        AppDec(static_cast<uint64_t>(fvMem.largeValue)); AppStr(" procs=");
        AppDec(static_cast<uint64_t>(fvProcs.longValue)); AppStr(" upSec=");
        AppDec(static_cast<uint64_t>(fvUp.largeValue)); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 4-DLL Utility (cfgmgr32+hid+authz+pdh, Exit=0x84)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_cfg_hid_authz_pdh_cxx23.exe";
        uint32_t ec = 0u, outLen = 0u;
        char outBuf[512]{};
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_cfg_hid_authz_pdh_cxx23.exe", cmd, &ec, outBuf, sizeof(outBuf), &outLen);
        bool ok  = (ran && ec == 0x84u && ContainsAscii(outBuf, outLen, "ALL_OK") &&
                    ContainsAscii(outBuf, outLen, "authzOk=1") && ContainsAscii(outBuf, outLen, "hidVid=0x627"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 4-DLL Utility (exit=0x");
        AppHex32(ec); AppStr(" len="); AppDec(outLen); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core AP Concurrency & Dual 0x82/0x84 Exit Auto-Reclamation
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaCfgHidAuthzPdh84Telemetry before{};
        (void)QueryCfgHidAuthzPdh84TelemetryMica(&before);

        ApWorker84Ctx ctx[4]{};
        void* th[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            ctx[i].id = i + 1u;
            th[i] = CreateThread(nullptr, 0u, &ApM84Worker, &ctx[i], 0u, nullptr);
        }
        uint32_t workersOk = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (th[i]) {
                (void)WaitForSingleObject(th[i], WAIT_INF);
                (void)CloseHandle(th[i]);
            }
            if (__atomic_load_n(&ctx[i].ok, __ATOMIC_ACQUIRE) != 0u) ++workersOk;
        }

        wchar_t leakCmd[] = L"win32_cfg_hid_authz_pdh84_test.exe /m84-leak";
        uint32_t leakEc = 0u, leakLen = 0u;
        char leakOut[64]{};
        bool ranLeak = RunChildCapture(L"C:\\Windows\\System32\\win32_cfg_hid_authz_pdh84_test.exe", leakCmd, &leakEc, leakOut, sizeof(leakOut), &leakLen);

        micant::abi::MicaCfgHidAuthzPdh84Telemetry after{};
        (void)QueryCfgHidAuthzPdh84TelemetryMica(&after);

        uint32_t rmRecl  = after.authzRmReclaimed - before.authzRmReclaimed;
        uint32_t ctxRecl = after.authzCtxReclaimed - before.authzCtxReclaimed;
        uint32_t pdhRecl = after.pdhQueriesReclaimed - before.pdhQueriesReclaimed;
        bool ok = (workersOk == 4u && ranLeak && leakEc == 0x84u &&
                   rmRecl == 1u && ctxRecl == 1u && pdhRecl == 2u &&
                   after.authzRmActive == 0u && after.authzCtxActive == 0u &&
                   after.pdhQueriesActive == 0u && after.pdhCountersActive == 0u &&
                   after.apOpsTotal >= 12u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: 4-Core AP Concurrency & Dual 0x82/0x84 Auto-Reclaim (workers=");
        AppDec(workersOk); AppStr("/4 rm=+"); AppDec(rmRecl); AppStr(" ctx=+"); AppDec(ctxRecl);
        AppStr(" pdh=+"); AppDec(pdhRecl); AppStr(" apOps="); AppDec(after.apOpsTotal); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 304-Export Unique WDK Audit (micadiag.sys Landmark 300 IAT, IOCTL 0x00220118)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM84WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDiagDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(kDiagDev); ++i) req.deviceName[i] = kDiagDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M84_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M84_MAGIC &&
                   rep.wdkExportCount == 304u &&
                   rep.sidBuildOk == 1u && rep.sidLengthBytes == 16u &&
                   rep.aclCreateOk == 1u && rep.aceCount == 2u &&
                   rep.sdBuildOk == 1u && rep.sdControlFlags == micant::abi::MICA_M84_SE_DACL_PRESENT);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 304-WDK SID/ACL/SD Audit (wdk=");
        AppDec(rep.wdkExportCount); AppStr(" sidLen="); AppDec(rep.sidLengthBytes);
        AppStr(" aces="); AppDec(rep.aceCount); AppStr(" sdCtrl=0x"); AppHex32(rep.sdControlFlags); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M84 Ring-0 Telemetry (50 Known DLLs, 65 API-Sets, 304 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaCfgHidAuthzPdh84Telemetry tel{};
        int32_t qOk = QueryCfgHidAuthzPdh84TelemetryMica(&tel);
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_M84_MAGIC &&
                   tel.cmNodesTotal == 10u && tel.cmQueriesTotal >= 20u &&
                   tel.hidDevicesLive == 2u && tel.hidQueriesTotal >= 10u &&
                   tel.authzRmActive == 0u && tel.authzCtxActive == 0u &&
                   tel.authzRmReclaimed >= 1u && tel.authzCtxReclaimed >= 1u &&
                   tel.authzChecksTotal >= 7u && tel.authzChecksAllowed >= 5u && tel.authzChecksDenied >= 2u &&
                   tel.pdhQueriesActive == 0u && tel.pdhCountersActive == 0u &&
                   tel.pdhQueriesReclaimed >= 2u && tel.pdhCollectionsTotal >= 10u &&
                   tel.apOpsTotal >= 12u && tel.wdkAclSidCalls >= 14u &&
                   tel.wdkExportCount == 304u && tel.knownDllCount == 50u && tel.apiSetCount == 65u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M84 Telemetry (dlls=");
        AppDec(tel.knownDllCount); AppStr(" apisets="); AppDec(tel.apiSetCount);
        AppStr(" wdk="); AppDec(tel.wdkExportCount); AppStr(" rmAct="); AppDec(tel.authzRmActive);
        AppStr(" pdhAct="); AppDec(tel.pdhQueriesActive); AppStr(" aclCalls="); AppDec(tel.wdkAclSidCalls); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 84] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
