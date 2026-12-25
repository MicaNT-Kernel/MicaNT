/**
 * @file win32_m88_test.cpp
 * @brief Milestone 88 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        Landmark 66 Sovereign Known System32 DLLs:
 *          - mswsock.dll       (63rd): AcceptEx, GetAcceptExSockaddrs, TransmitFile, ConnectEx, DisconnectEx
 *          - dhcpcsvc.dll      (64th): DhcpCApiInitialize, DhcpRequestParams (size query + values), DhcpRegisterParamChange
 *          - wlanapi.dll       (65th): WlanOpenHandle, WlanEnumInterfaces, WlanGetAvailableNetworkList, WlanScan, WlanQueryInterface
 *          - bluetoothapis.dll (66th): Radio/Device discovery, BluetoothGetRadioInfo, BluetoothEnableDiscovery toggle
 *        Unmodified Retail C++23 4-DLL Utility (Exit=0x88),
 *        4-Core AP Concurrency & Triple 0x98/0x9A/0x9C Exit Auto-Reclaim,
 *        Landmark 336-Export Unique WDK Audit (micadiag.sys 332 IAT, IOCTL 0x00220128),
 *        and Zero-Leak M88 Ring-0 Telemetry (66 Known DLLs, 81 API-Sets, 336 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/net_wlan_bth88.hpp"

extern "C" {

static constexpr uint32_t STD_OUT_H      = static_cast<uint32_t>(-11);
static constexpr uint32_t STARTF_STDHAND = 0x00000100u;
static constexpr uint32_t WAIT_INF       = 0xFFFFFFFFu;
static constexpr uint64_t INV_SOCK       = ~0ULL;

struct SecurityAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb; uint32_t pad0; wchar_t* lpReserved; wchar_t* lpDesktop; wchar_t* lpTitle;
    uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize;
    uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute; uint32_t dwFlags;
    uint16_t wShowWindow; uint16_t cbReserved2; uint32_t pad1; uint8_t* lpReserved2;
    void* hStdInput; void* hStdOutput; void* hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct TestWsaData { uint8_t raw[408]; };
struct TestSockAddrIn { uint16_t sin_family; uint16_t sin_port; uint32_t sin_addr; uint8_t sin_zero[8]; };
struct TestOverlapped { uint64_t i1, i2; uint32_t o1, o2; void* hEvent; };
struct TestTransmitBufs { void* head; uint32_t headLen; uint32_t p0; void* tail; uint32_t tailLen; uint32_t p1; };

struct TestDhcpParams { uint32_t flags; uint32_t optId; int32_t isVen; uint32_t p0; uint8_t* data; uint32_t nBytes; uint32_t p1; };
struct TestDhcpParamsArray { uint32_t nParams; uint32_t p0; TestDhcpParams* params; };

struct TestWlanIfInfo { uint8_t guid[16]; wchar_t desc[256]; uint32_t state; };
struct TestWlanIfList { uint32_t count; uint32_t idx; TestWlanIfInfo info[1]; };
struct TestDot11Ssid { uint32_t len; uint8_t ssid[32]; };
struct TestWlanAvailNet {
    wchar_t prof[256]; TestDot11Ssid ssid; uint32_t bssType; uint32_t numBss; int32_t conn;
    uint32_t notConn; uint32_t numPhy; uint32_t phy[8]; int32_t morePhy;
    uint32_t sigQual; int32_t secEn; uint32_t authAlg; uint32_t ciphAlg; uint32_t flags; uint32_t res;
};
struct TestWlanAvailList { uint32_t count; uint32_t idx; TestWlanAvailNet net[1]; };

struct TestBthFindRadParams { uint32_t dwSize; };
struct TestBthRadioInfo { uint32_t dwSize; uint32_t p0; uint64_t addr; wchar_t name[248]; uint32_t cls; uint16_t sub; uint16_t mfg; };
struct TestBthDevSearchParams { uint32_t dwSize; uint8_t pad[36]; };
struct TestBthDevInfo {
    uint32_t dwSize; uint32_t p0; uint64_t addr; uint32_t cls;
    int32_t fConn; int32_t fRem; int32_t fAuth;
    uint16_t t1[8]; uint16_t t2[8]; wchar_t name[248];
};

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll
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
__declspec(dllimport) int32_t  QueryM88TelemetryMica(micant::abi::MicaM88Telemetry* outTel) noexcept;

// ws2_32.dll
__declspec(dllimport) int32_t  WSAStartup(uint16_t ver, TestWsaData* data) noexcept;
__declspec(dllimport) int32_t  WSACleanup() noexcept;
__declspec(dllimport) uint64_t socket(int32_t af, int32_t type, int32_t proto) noexcept;
__declspec(dllimport) int32_t  bind(uint64_t s, const void* name, int32_t len) noexcept;
__declspec(dllimport) int32_t  listen(uint64_t s, int32_t backlog) noexcept;
__declspec(dllimport) int32_t  closesocket(uint64_t s) noexcept;

// Sovereign mswsock.dll (63rd Known DLL)
__declspec(dllimport) int32_t  AcceptEx(uint64_t sL, uint64_t sA, void* buf, uint32_t rxLen, uint32_t lLen, uint32_t rLen, uint32_t* got, TestOverlapped* ov) noexcept;
__declspec(dllimport) void     GetAcceptExSockaddrs(void* buf, uint32_t rxLen, uint32_t lLen, uint32_t rLen, void** ppL, int32_t* pLL, void** ppR, int32_t* pRL) noexcept;
__declspec(dllimport) int32_t  TransmitFile(uint64_t s, void* hF, uint32_t nW, uint32_t nS, TestOverlapped* ov, TestTransmitBufs* tb, uint32_t res) noexcept;
__declspec(dllimport) int32_t  DisconnectEx(uint64_t s, TestOverlapped* ov, uint32_t fl, uint32_t res) noexcept;

// Sovereign dhcpcsvc.dll (64th Known DLL)
__declspec(dllimport) uint32_t DhcpCApiInitialize(uint32_t* ver) noexcept;
__declspec(dllimport) void     DhcpCApiCleanup() noexcept;
__declspec(dllimport) uint32_t DhcpRequestParams(uint32_t fl, void* res, wchar_t* adp, void* cls, TestDhcpParamsArray sArr, TestDhcpParamsArray rArr, uint8_t* buf, uint32_t* pSz, wchar_t* reqId) noexcept;
__declspec(dllimport) uint32_t DhcpRegisterParamChange(uint32_t fl, void* res, wchar_t* adp, void* cls, TestDhcpParamsArray pArr, void* handleOut) noexcept;
__declspec(dllimport) uint32_t DhcpDeRegisterParamChange(uint32_t fl, void* res, void* ev) noexcept;

// Sovereign wlanapi.dll (65th Known DLL)
__declspec(dllimport) uint32_t WlanOpenHandle(uint32_t ver, void* res, uint32_t* negVer, void** ph) noexcept;
__declspec(dllimport) uint32_t WlanCloseHandle(void* h, void* res) noexcept;
__declspec(dllimport) uint32_t WlanEnumInterfaces(void* h, void* res, void** ppList) noexcept;
__declspec(dllimport) uint32_t WlanGetAvailableNetworkList(void* h, const void* guid, uint32_t fl, void* res, void** ppList) noexcept;
__declspec(dllimport) uint32_t WlanScan(void* h, const void* guid, const void* ssid, const void* ie, void* res) noexcept;
__declspec(dllimport) uint32_t WlanQueryInterface(void* h, const void* guid, uint32_t op, void* res, uint32_t* pSz, void** ppData, uint32_t* pVt) noexcept;
__declspec(dllimport) void     WlanFreeMemory(void* p) noexcept;

// Sovereign bluetoothapis.dll (66th Known DLL)
__declspec(dllimport) void*    BluetoothFindFirstRadio(const TestBthFindRadParams* p, void** phRad) noexcept;
__declspec(dllimport) int32_t  BluetoothFindNextRadio(void* hFind, void** phRad) noexcept;
__declspec(dllimport) int32_t  BluetoothFindRadioClose(void* hFind) noexcept;
__declspec(dllimport) uint32_t BluetoothGetRadioInfo(void* hRad, TestBthRadioInfo* pInfo) noexcept;
__declspec(dllimport) void*    BluetoothFindFirstDevice(const void* pSp, TestBthDevInfo* pDi) noexcept;
__declspec(dllimport) int32_t  BluetoothFindNextDevice(void* hFind, TestBthDevInfo* pDi) noexcept;
__declspec(dllimport) int32_t  BluetoothFindDeviceClose(void* hFind) noexcept;
__declspec(dllimport) int32_t  BluetoothIsDiscoverable(void* hRad) noexcept;
__declspec(dllimport) int32_t  BluetoothIsConnectable(void* hRad) noexcept;
__declspec(dllimport) int32_t  BluetoothEnableDiscovery(void* hRad, int32_t en) noexcept;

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

struct ApWorker88Ctx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApM88Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorker88Ctx*>(param);
    bool good = true;
    wchar_t adp[] = L"e1000e0";
    for (uint32_t iter = 0u; iter < 3u && good; ++iter) {
        uint32_t negV = 0u;
        void* hWlan = nullptr;
        if (WlanOpenHandle(2u, nullptr, &negV, &hWlan) != 0u || !hWlan || WlanCloseHandle(hWlan, nullptr) != 0u) good = false;

        void* hDhcp = nullptr;
        TestDhcpParamsArray emptyArr{};
        if (DhcpRegisterParamChange(0u, nullptr, adp, nullptr, emptyArr, &hDhcp) != 0u || !hDhcp ||
            DhcpDeRegisterParamChange(0u, nullptr, hDhcp) != 0u) good = false;

        TestBthFindRadParams frp{ sizeof(TestBthFindRadParams) };
        void* hRad = nullptr;
        void* hFind = BluetoothFindFirstRadio(&frp, &hRad);
        if (!hFind || !hRad || !BluetoothFindRadioClose(hFind) || !CloseHandle(hRad)) good = false;
    }
    __atomic_store_n(&ctx->ok, good ? 1u : 0u, __ATOMIC_RELEASE);
    return good ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Leak-reclamation child mode: leaks 1 WLAN (0x98), 1 BT Find + Radio (0x9A), and 1 DHCP Reg (0x9C)!
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && ContainsWide(cmdLine, L"/m88-leak")) {
        uint32_t nv = 0u; void* hW = nullptr;
        (void)WlanOpenHandle(2u, nullptr, &nv, &hW);
        wchar_t adp[] = L"e1000e0";
        TestDhcpParamsArray ea{}; void* hD = nullptr;
        (void)DhcpRegisterParamChange(0u, nullptr, adp, nullptr, ea, &hD);
        TestBthFindRadParams frp{ sizeof(TestBthFindRadParams) };
        void* hRad = nullptr;
        (void)BluetoothFindFirstRadio(&frp, &hRad);
        ExitProcess(0x88u);
    }

    AppStr("=== [MILESTONE 88] Landmark 66 Known DLLs (mswsock/dhcpcsvc/wlanapi/bluetoothapis) + 81 API-Sets + Landmark 336-WDK Suite ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign mswsock.dll (63rd Known DLL) AcceptEx + TransmitFile + DisconnectEx
    // ------------------------------------------------------------------------
    {
        TestWsaData wsa{};
        int32_t wsOk = WSAStartup(0x0202u, &wsa);
        uint64_t sL = socket(2, 1, 6);
        uint64_t sA = socket(2, 1, 6);
        TestSockAddrIn sa{};
        sa.sin_family = 2u;
        sa.sin_addr   = 0x0100007Fu;
        sa.sin_port   = 0x8849u; // network order
        (void)bind(sL, &sa, sizeof(sa));
        (void)listen(sL, 4);

        uint8_t outBuf[128]{};
        uint32_t rxGot = 0u;
        TestOverlapped ov{};
        int32_t accOk = AcceptEx(sL, sA, outBuf, 0u, 32u, 32u, &rxGot, &ov);
        void* pLoc = nullptr; void* pRem = nullptr;
        int32_t lLen = 0, rLen = 0;
        GetAcceptExSockaddrs(outBuf, 0u, 32u, 32u, &pLoc, &lLen, &pRem, &rLen);
        bool saOk = (pLoc == outBuf && pRem == outBuf + 32u && lLen == 16 && rLen == 16 &&
                     static_cast<const TestSockAddrIn*>(pLoc)->sin_family == 2u);

        char hdr[] = "MICANT-M88-HEADER";
        char trl[] = "MICANT-M88-TAIL";
        TestTransmitBufs tb{ hdr, 17u, 0u, trl, 15u, 0u };
        int32_t tfOk  = TransmitFile(sA, nullptr, 0u, 0u, nullptr, &tb, 0u);
        int32_t disOk = DisconnectEx(sA, nullptr, 0u, 0u);
        if (sA != INV_SOCK) (void)closesocket(sA);
        if (sL != INV_SOCK) (void)closesocket(sL);
        (void)WSACleanup();

        bool ok = (wsOk == 0 && sL != INV_SOCK && sA != INV_SOCK && accOk == 1 && saOk && tfOk == 1 && disOk == 1);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign mswsock.dll (63rd) AcceptEx/TransmitFile/DisconnectEx (lLen=");
        AppDec(static_cast<uint32_t>(lLen)); AppStr(" tf="); AppDec(static_cast<uint32_t>(tfOk)); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign dhcpcsvc.dll (64th Known DLL) Lease Params & Registration
    // ------------------------------------------------------------------------
    {
        uint32_t ver = 0u;
        uint32_t iRc = DhcpCApiInitialize(&ver);
        TestDhcpParams rec[3]{};
        rec[0].optId = 1u;  // Subnet mask
        rec[1].optId = 3u;  // Router
        rec[2].optId = 15u; // Domain
        TestDhcpParamsArray sArr{ 0u, 0u, nullptr };
        TestDhcpParamsArray rArr{ 3u, 0u, rec };
        wchar_t adp[] = L"e1000e0";

        // Authentic two-call pattern: small buffer -> ERROR_MORE_DATA (234) with exact size
        uint32_t sz = 4u;
        uint8_t buf[128]{};
        uint32_t rcSmall = DhcpRequestParams(2u, nullptr, adp, nullptr, sArr, rArr, buf, &sz, nullptr);
        uint32_t reqSz = sz;
        sz = sizeof(buf);
        uint32_t rcFull = DhcpRequestParams(2u, nullptr, adp, nullptr, sArr, rArr, buf, &sz, nullptr);

        void* hReg = nullptr;
        uint32_t rcReg = DhcpRegisterParamChange(0u, nullptr, adp, nullptr, rArr, &hReg);
        uint32_t rcDer = hReg ? DhcpDeRegisterParamChange(0u, nullptr, hReg) : 6u;
        DhcpCApiCleanup();

        bool maskOk = (rec[0].nBytes == 4u && rec[0].data && rec[0].data[0] == 255u && rec[0].data[3] == 0u);
        bool gwOk   = (rec[1].nBytes == 4u && rec[1].data && rec[1].data[0] == 10u && rec[1].data[3] == 2u);
        bool domOk  = (rec[2].nBytes == 12u && rec[2].data && ContainsAscii(reinterpret_cast<const char*>(rec[2].data), 12u, "micant.local"));
        bool ok = (iRc == 0u && ver == 2u && rcSmall == 234u && reqSz == 20u &&
                   rcFull == 0u && maskOk && gwOk && domOk && rcReg == 0u && hReg != nullptr && rcDer == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign dhcpcsvc.dll (64th) Lease Params & RegChange (ver=");
        AppDec(ver); AppStr(" reqSz="); AppDec(reqSz); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign wlanapi.dll (65th Known DLL) Native Wi-Fi 802.11 Stack
    // ------------------------------------------------------------------------
    {
        uint32_t negVer = 0u;
        void* hWlan = nullptr;
        uint32_t rcOp = WlanOpenHandle(2u, nullptr, &negVer, &hWlan);
        void* pIfRaw = nullptr;
        uint32_t rcIf = hWlan ? WlanEnumInterfaces(hWlan, nullptr, &pIfRaw) : 6u;
        bool ok = (rcOp == 0u && negVer == 2u && hWlan != nullptr && rcIf == 0u && pIfRaw != nullptr);
        uint32_t netCnt = 0u, chNum = 0u, sig0 = 0u;
        if (ok) {
            auto* ifList = static_cast<TestWlanIfList*>(pIfRaw);
            if (ifList->count != 1u || ifList->info[0].state != 1u || !ContainsWide(ifList->info[0].desc, L"Wi-Fi 7")) ok = false;

            uint32_t rcScan = WlanScan(hWlan, ifList->info[0].guid, nullptr, nullptr, nullptr);
            void* pNetRaw = nullptr;
            uint32_t rcNet = WlanGetAvailableNetworkList(hWlan, ifList->info[0].guid, 0u, nullptr, &pNetRaw);
            uint32_t qSz = 0u; void* pCh = nullptr;
            uint32_t rcCh = WlanQueryInterface(hWlan, ifList->info[0].guid, 8u, nullptr, &qSz, &pCh, nullptr);
            if (rcScan != 0u || rcNet != 0u || !pNetRaw || rcCh != 0u || !pCh || qSz != 4u) {
                ok = false;
            } else {
                auto* nl = static_cast<TestWlanAvailList*>(pNetRaw);
                netCnt = nl->count;
                sig0   = nl->net[0].sigQual;
                chNum  = *static_cast<const uint32_t*>(pCh);
                if (netCnt != 2u || sig0 != 96u || chNum != 149u || !ContainsWide(nl->net[0].prof, L"MicaNT-5G")) ok = false;
            }
            if (pCh) WlanFreeMemory(pCh);
            if (pNetRaw) WlanFreeMemory(pNetRaw);
            WlanFreeMemory(pIfRaw);
        }
        uint32_t rcCl = hWlan ? WlanCloseHandle(hWlan, nullptr) : 6u;
        if (rcCl != 0u) ok = false;
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign wlanapi.dll (65th) Native Wi-Fi 802.11 (nets=");
        AppDec(netCnt); AppStr(" sig="); AppDec(sig0); AppStr(" ch="); AppDec(chNum); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign bluetoothapis.dll (66th Known DLL) Radios & Devices
    // ------------------------------------------------------------------------
    {
        TestBthFindRadParams frp{ sizeof(TestBthFindRadParams) };
        void* hRad = nullptr;
        void* hRadFind = BluetoothFindFirstRadio(&frp, &hRad);
        TestBthRadioInfo bri{}; bri.dwSize = sizeof(bri);
        uint32_t riRc = hRad ? BluetoothGetRadioInfo(hRad, &bri) : 6u;
        void* hRad2 = nullptr;
        int32_t nextRad = hRadFind ? BluetoothFindNextRadio(hRadFind, &hRad2) : 1;

        int32_t conn = hRad ? BluetoothIsConnectable(hRad) : 0;
        int32_t disc0 = hRad ? BluetoothIsDiscoverable(hRad) : 1;
        int32_t prev1 = hRad ? BluetoothEnableDiscovery(hRad, 1) : 1;
        int32_t disc1 = hRad ? BluetoothIsDiscoverable(hRad) : 0;
        int32_t prev2 = hRad ? BluetoothEnableDiscovery(hRad, 0) : 0;

        TestBthDevSearchParams dsp{}; dsp.dwSize = sizeof(dsp);
        TestBthDevInfo di0{}; di0.dwSize = sizeof(di0);
        void* hDevFind = BluetoothFindFirstDevice(&dsp, &di0);
        TestBthDevInfo di1{}; di1.dwSize = sizeof(di1);
        int32_t gotDev1 = hDevFind ? BluetoothFindNextDevice(hDevFind, &di1) : 0;
        TestBthDevInfo di2{}; di2.dwSize = sizeof(di2);
        int32_t gotDev2 = hDevFind ? BluetoothFindNextDevice(hDevFind, &di2) : 1;

        int32_t clDev = hDevFind ? BluetoothFindDeviceClose(hDevFind) : 0;
        int32_t clRadF = hRadFind ? BluetoothFindRadioClose(hRadFind) : 0;
        int32_t clRadH = hRad ? CloseHandle(hRad) : 0;

        bool ok = (hRadFind != nullptr && hRad != nullptr && riRc == 0u &&
                   bri.addr == 0x001A7DDA7113ULL && ContainsWide(bri.name, L"BT 5.4") &&
                   nextRad == 0 && conn == 1 && disc0 == 0 && prev1 == 0 && disc1 == 1 && prev2 == 1 &&
                   hDevFind != nullptr && di0.fConn == 1 && ContainsWide(di0.name, L"Controller") &&
                   gotDev1 == 1 && ContainsWide(di1.name, L"Headset") && gotDev2 == 0 &&
                   clDev == 1 && clRadF == 1 && clRadH == 1);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign bluetoothapis.dll (66th) Radios & Devices (sub=0x");
        AppHex32(bri.sub); AppStr(" devs=2)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 4-DLL Utility (ZERO MicaNT Headers!)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_m88_cxx23.exe";
        uint32_t exitCode = 0u, capLen = 0u;
        char capBuf[512]{};
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_m88_cxx23.exe", cmd, &exitCode, capBuf, sizeof(capBuf), &capLen);
        bool ok = (ran && exitCode == 0x88u && ContainsAscii(capBuf, capLen, "[unmod_m88_cxx23] OK:"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 4-DLL Utility (Exit=0x");
        AppHex32(exitCode); AppStr(" out="); AppDec(capLen); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core Physical AP Concurrency + Triple 0x98/0x9A/0x9C Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM88Telemetry tBefore{};
        (void)QueryM88TelemetryMica(&tBefore);

        ApWorker88Ctx wctx[3]{ { 1u, 0u }, { 2u, 0u }, { 3u, 0u } };
        void* hTh[3]{};
        for (int i = 0; i < 3; ++i) {
            hTh[i] = CreateThread(nullptr, 0u, &ApM88Worker, &wctx[i], 0u, nullptr);
        }
        bool workersOk = true;
        for (int i = 0; i < 3; ++i) {
            if (!hTh[i]) { workersOk = false; continue; }
            (void)WaitForSingleObject(hTh[i], WAIT_INF);
            (void)CloseHandle(hTh[i]);
            if (__atomic_load_n(&wctx[i].ok, __ATOMIC_ACQUIRE) != 1u) workersOk = false;
        }

        wchar_t leakCmd[] = L"win32_m88_test.exe /m88-leak";
        uint32_t leakExit = 0u, leakOutLen = 0u;
        char leakOut[128]{};
        bool leakRan = RunChildCapture(L"C:\\Windows\\System32\\win32_m88_test.exe", leakCmd, &leakExit, leakOut, sizeof(leakOut), &leakOutLen);

        micant::abi::MicaM88Telemetry tAfter{};
        (void)QueryM88TelemetryMica(&tAfter);

        bool ok = (workersOk && leakRan && leakExit == 0x88u &&
                   tAfter.apOpsTotal > tBefore.apOpsTotal &&
                   tAfter.wlanClientsReclaimed >= tBefore.wlanClientsReclaimed + 1u &&
                   tAfter.bthHandlesReclaimed >= tBefore.bthHandlesReclaimed + 2u &&
                   tAfter.dhcpRegsReclaimed >= tBefore.dhcpRegsReclaimed + 1u &&
                   tAfter.wlanClientsActive == 0u && tAfter.bthHandlesActive == 0u &&
                   tAfter.dhcpRegsActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: 4-Core AP Concurrency & Triple 0x98/0x9A/0x9C Reclaim (apOps=");
        AppDec(tAfter.apOpsTotal); AppStr(" recWlan="); AppDec(tAfter.wlanClientsReclaimed);
        AppStr(" recBth="); AppDec(tAfter.bthHandlesReclaimed);
        AppStr(" recDhcp="); AppDec(tAfter.dhcpRegsReclaimed); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 336-Export Unique WDK Audit (micadiag.sys 332 IAT!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM88WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char devName[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(devName); ++i) req.deviceName[i] = devName[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M88_WDK_AUDIT;
        req.outputLength  = sizeof(rep);
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        int32_t ioOk = DeviceIoControlMica(&req);

        bool ok = (ioOk == 1 && rep.magic == micant::abi::MICA_M88_MAGIC &&
                   rep.wdkExportCount == 336u &&
                   rep.avlEnumRestartOk == 1u && rep.avlEnumNoSplayOk == 1u &&
                   rep.avlGetElementOk == 1u && rep.avlEnumCount == 12u &&
                   rep.timeFieldsToTimeOk == 1u && rep.rtlCheckBitOk == 1u &&
                   rep.bitScanMsbLsbOk == 1u && rep.ulongByteSwapOk == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 336-WDK AVL Enum/TimeFields/BitScan Audit (enum=");
        AppDec(rep.avlEnumCount); AppStr(" tf="); AppDec(rep.timeFieldsToTimeOk);
        AppStr(" bit="); AppDec(rep.bitScanMsbLsbOk); AppStr(" swap="); AppDec(rep.ulongByteSwapOk); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M88 Ring-0 Telemetry (66 Known DLLs, 81 API-Sets, 336 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM88Telemetry tel{};
        int32_t qOk = QueryM88TelemetryMica(&tel);
        bool ok = (qOk == 1 && tel.magic == micant::abi::MICA_M88_MAGIC &&
                   tel.knownDllCount == 66u && tel.apiSetCount >= 81u && tel.wdkExportCount == 336u &&
                   tel.wlanClientsActive == 0u && tel.bthHandlesActive == 0u && tel.dhcpRegsActive == 0u &&
                   tel.mswsockAcceptExTotal >= 2u && tel.mswsockTransmitTotal >= 2u &&
                   tel.dhcpParamQueries >= 6u && tel.wlanScansTotal >= 1u &&
                   tel.bthDiscoveryToggles >= 2u && tel.wdkAvlBitTimeCalls >= 40u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M88 Telemetry (DLLs=");
        AppDec(tel.knownDllCount); AppStr(" ApiSets="); AppDec(tel.apiSetCount);
        AppStr(" WDK="); AppDec(tel.wdkExportCount);
        AppStr(" accEx="); AppDec(tel.mswsockAcceptExTotal);
        AppStr(" dhcpQ="); AppDec(tel.dhcpParamQueries);
        AppStr(" wdkCalls="); AppDec(tel.wdkAvlBitTimeCalls); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 88] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
