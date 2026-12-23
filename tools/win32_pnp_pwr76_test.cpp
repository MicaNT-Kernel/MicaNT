/**
 * @file win32_pnp_pwr76_test.cpp
 * @brief Milestone 76 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        Sovereign setupapi.dll (31st Known DLL: Live PCIe/ACPI DevNodes & Device Interfaces),
 *        Sovereign powrprof.dll (32nd Known DLL: ACPI Caps, 4-Core ProcessorInfo, Power Schemes),
 *        AP-Core Concurrency & HDEVINFO Auto-Reclaim, Unmodified Retail C++23 Utility,
 *        & Landmark 240-Export WDK PnP/Power Audit!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/pnp_power76.hpp"

extern "C" {

struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct Win64SpDevinfoData {
    uint32_t cbSize;
    micant::abi::MicaGuid16 ClassGuid;
    uint32_t DevInst;
    uintptr_t Reserved;
};
struct Win64SpDeviceInterfaceData {
    uint32_t cbSize;
    micant::abi::MicaGuid16 InterfaceClassGuid;
    uint32_t Flags;
    uintptr_t Reserved;
};
struct Win64SpDetailW { uint32_t cbSize; wchar_t DevicePath[128]; };
struct Win64SpDetailA { uint32_t cbSize; char    DevicePath[128]; };

struct Win64SysPowerCaps {
    uint8_t PowerButtonPresent, SleepButtonPresent, LidPresent, SystemS1, SystemS2, SystemS3, SystemS4, SystemS5;
    uint8_t padA[5], ThermalControl, ProcessorThrottle, MinThr, MaxThr, padB[13], SystemBatteriesPresent, padC[25];
    uint32_t AcOnLineWake, SoftLidWake, RtcWake, MinDevWake, DefLowLatWake;
};
static_assert(sizeof(Win64SysPowerCaps) == 76);

struct Win64SysBatState {
    uint8_t AcOnLine, BatteryPresent, Charging, Discharging, Spare[3], Tag;
    uint32_t MaxCapacity, RemainingCapacity, Rate, EstimatedTime, Alert1, Alert2;
};
static_assert(sizeof(Win64SysBatState) == 32);

struct Win64ProcPwrInfo { uint32_t Number, MaxMhz, CurrentMhz, MhzLimit, MaxIdleState, CurrentIdleState; };
static_assert(sizeof(Win64ProcPwrInfo) == 24);

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void*    LocalFree(void* hMem) noexcept;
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
__declspec(dllimport) int32_t  QueryPnpPwr76TelemetryMica(micant::abi::MicaPnpPwr76Telemetry* outTel) noexcept;

// --- Dynamic Imports: setupapi.dll (31st Known DLL!) ---
__declspec(dllimport) void*    SetupDiGetClassDevsW(const micant::abi::MicaGuid16* g, const wchar_t* en, void* hw, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  SetupDiDestroyDeviceInfoList(void* h) noexcept;
__declspec(dllimport) int32_t  SetupDiEnumDeviceInfo(void* h, uint32_t idx, Win64SpDevinfoData* did) noexcept;
__declspec(dllimport) int32_t  SetupDiGetDeviceRegistryPropertyW(void* h, const Win64SpDevinfoData* did, uint32_t prop, uint32_t* rtype, uint8_t* buf, uint32_t sz, uint32_t* req) noexcept;
__declspec(dllimport) int32_t  SetupDiGetDeviceRegistryPropertyA(void* h, const Win64SpDevinfoData* did, uint32_t prop, uint32_t* rtype, uint8_t* buf, uint32_t sz, uint32_t* req) noexcept;
__declspec(dllimport) int32_t  SetupDiGetDeviceInstanceIdW(void* h, const Win64SpDevinfoData* did, wchar_t* buf, uint32_t sz, uint32_t* req) noexcept;
__declspec(dllimport) int32_t  SetupDiEnumDeviceInterfaces(void* h, const Win64SpDevinfoData* did, const micant::abi::MicaGuid16* g, uint32_t idx, Win64SpDeviceInterfaceData* out) noexcept;
__declspec(dllimport) int32_t  SetupDiGetDeviceInterfaceDetailW(void* h, const Win64SpDeviceInterfaceData* ifd, void* det, uint32_t sz, uint32_t* req, Win64SpDevinfoData* did) noexcept;
__declspec(dllimport) int32_t  SetupDiGetDeviceInterfaceDetailA(void* h, const Win64SpDeviceInterfaceData* ifd, void* det, uint32_t sz, uint32_t* req, Win64SpDevinfoData* did) noexcept;
__declspec(dllimport) int32_t  SetupDiClassNameFromGuidW(const micant::abi::MicaGuid16* g, wchar_t* name, uint32_t sz, uint32_t* req) noexcept;
__declspec(dllimport) int32_t  SetupDiClassGuidsFromNameW(const wchar_t* name, micant::abi::MicaGuid16* list, uint32_t sz, uint32_t* req) noexcept;

// --- Dynamic Imports: powrprof.dll (32nd Known DLL!) ---
__declspec(dllimport) int32_t  CallNtPowerInformation(uint32_t lvl, void* inB, uint32_t inL, void* outB, uint32_t outL) noexcept;
__declspec(dllimport) uint8_t  GetPwrCapabilities(Win64SysPowerCaps* spc) noexcept;
__declspec(dllimport) uint8_t  IsPwrShutdownAllowed() noexcept;
__declspec(dllimport) uint32_t PowerDeterminePlatformRole() noexcept;
__declspec(dllimport) uint32_t PowerGetActiveScheme(void* key, micant::abi::MicaGuid16** ppGuid) noexcept;
__declspec(dllimport) uint32_t PowerSetActiveScheme(void* key, const micant::abi::MicaGuid16* pGuid) noexcept;
__declspec(dllimport) uint32_t PowerEnumerate(void* key, const micant::abi::MicaGuid16* sch, const micant::abi::MicaGuid16* sub, uint32_t flags, uint32_t idx, uint8_t* buf, uint32_t* sz) noexcept;
__declspec(dllimport) uint32_t PowerReadFriendlyName(void* key, const micant::abi::MicaGuid16* sch, const micant::abi::MicaGuid16* sub, const micant::abi::MicaGuid16* set, uint8_t* buf, uint32_t* sz) noexcept;
__declspec(dllimport) uint32_t PowerReadACValueIndex(void* key, const micant::abi::MicaGuid16* sch, const micant::abi::MicaGuid16* sub, const micant::abi::MicaGuid16* set, uint32_t* val) noexcept;
__declspec(dllimport) uint32_t PowerWriteACValueIndex(void* key, const micant::abi::MicaGuid16* sch, const micant::abi::MicaGuid16* sub, const micant::abi::MicaGuid16* set, uint32_t val) noexcept;
__declspec(dllimport) uint32_t PowerReadDCValueIndex(void* key, const micant::abi::MicaGuid16* sch, const micant::abi::MicaGuid16* sub, const micant::abi::MicaGuid16* set, uint32_t* val) noexcept;
__declspec(dllimport) uint32_t PowerWriteDCValueIndex(void* key, const micant::abi::MicaGuid16* sch, const micant::abi::MicaGuid16* sub, const micant::abi::MicaGuid16* set, uint32_t val) noexcept;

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

static constexpr micant::abi::MicaGuid16 kGuidDevClassNet =
    {0x4D36E972u, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}};
static constexpr micant::abi::MicaGuid16 kGuidIfaceDisk =
    {0x53F56307u, 0xB6BFu, 0x11D0u, {0x94,0xF2,0x00,0xA0,0xC9,0x1E,0xFB,0x8B}};
static constexpr micant::abi::MicaGuid16 kGuidIfaceNet =
    {0xCAC88484u, 0x7515u, 0x4C03u, {0x82,0xE6,0x71,0xA8,0x7A,0xBA,0xC3,0x61}};
static constexpr micant::abi::MicaGuid16 kGuidBalanced =
    {0x381B4222u, 0xF694u, 0x41F0u, {0x96,0x85,0xFF,0x5B,0xB2,0x60,0xDF,0x2E}};
static constexpr micant::abi::MicaGuid16 kGuidHighPerf =
    {0x8C5E7FDAu, 0xE8BFu, 0x4A96u, {0x9A,0x85,0xA6,0xE2,0x3A,0x8C,0x63,0x5C}};
static constexpr micant::abi::MicaGuid16 kGuidSubProc =
    {0x54533251u, 0x82BEu, 0x4824u, {0x96,0xC1,0x47,0xB6,0x0B,0x74,0x0D,0x00}};
static constexpr micant::abi::MicaGuid16 kGuidProcMax =
    {0xBC5038F7u, 0x23E0u, 0x4960u, {0x96,0xDA,0x33,0xAB,0xAF,0x59,0x35,0xEC}};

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
static bool GuidEq(const micant::abi::MicaGuid16& a, const micant::abi::MicaGuid16& b) noexcept {
    const auto* pa = reinterpret_cast<const uint8_t*>(&a);
    const auto* pb = reinterpret_cast<const uint8_t*>(&b);
    for (size_t i = 0u; i < 16u; ++i) if (pa[i] != pb[i]) return false;
    return true;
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

struct ApPnpPwrCtx {
    volatile uint32_t cpuId;
    volatile uint32_t ok;
};

static uint32_t ApPnpPwrWorker(void* param) noexcept {
    auto* ctx = static_cast<ApPnpPwrCtx*>(param);
    if (!ctx) return 1u;
    ctx->cpuId = GetCurrentProcessorNumber();

    void* h = SetupDiGetClassDevsW(nullptr, nullptr, nullptr, micant::abi::MICA_DIGCF_ALLCLASSES | micant::abi::MICA_DIGCF_PRESENT);
    Win64SpDevinfoData did{}; did.cbSize = sizeof(did);
    uint32_t cnt = 0u;
    bool devOk = (h != reinterpret_cast<void*>(~static_cast<uintptr_t>(0u)));
    if (devOk) {
        while (SetupDiEnumDeviceInfo(h, cnt, &did)) ++cnt;
        SetupDiDestroyDeviceInfoList(h);
    }

    micant::abi::MicaGuid16* act = nullptr;
    bool pwrOk = (PowerGetActiveScheme(nullptr, &act) == 0u && act != nullptr && GuidEq(*act, kGuidBalanced));
    if (act) LocalFree(act);

    ctx->ok = (devOk && cnt >= 4u && pwrOk) ? 1u : 0u;
    return ctx->ok ? 0u : 2u;
}

static void RunDevInfoLeakChild() noexcept {
    // Open 2 Ring-0 HDEVINFO sets and exit WITHOUT destroying -> Ring-0 4-point exit auto-reclaim!
    void* h1 = SetupDiGetClassDevsW(nullptr, nullptr, nullptr, micant::abi::MICA_DIGCF_ALLCLASSES);
    void* h2 = SetupDiGetClassDevsW(&kGuidDevClassNet, nullptr, nullptr, micant::abi::MICA_DIGCF_PRESENT);
    void* inv = reinterpret_cast<void*>(~static_cast<uintptr_t>(0u));
    ExitProcess((h1 != inv && h2 != inv) ? 0x7Bu : 0xEEu);
}

} // namespace

void mainCRTStartup() noexcept {
    if (WContains(GetCommandLineW(), L"/devinfo-leak")) {
        RunDevInfoLeakChild();
        return;
    }

    void* hOut = GetStdHandle(0xFFFFFFF5u);
    AppStr("=== [MILESTONE 76] Sovereign setupapi.dll (31) + powrprof.dll (32) + Retail C++23 + 240-WDK ===\r\n");
    Flush(hOut);

    uint32_t passed = 0u;
    void* const kInv = reinterpret_cast<void*>(~static_cast<uintptr_t>(0u));

    // ------------------------------------------------------------------------
    // Test 1: Sovereign setupapi.dll Live PCIe/ACPI DevNode Enumeration & Properties
    // ------------------------------------------------------------------------
    {
        void* hDev = SetupDiGetClassDevsW(nullptr, nullptr, nullptr,
                                          micant::abi::MICA_DIGCF_ALLCLASSES | micant::abi::MICA_DIGCF_PRESENT);
        uint32_t devCnt = 0u, pciCnt = 0u;
        bool sawRoot = false, twoCallOk = false, ansiPropOk = false, instOk = false;
        if (hDev != kInv) {
            Win64SpDevinfoData did{}; did.cbSize = sizeof(did);
            for (uint32_t i = 0u; SetupDiEnumDeviceInfo(hDev, i, &did); ++i) {
                ++devCnt;
                wchar_t instW[64]{};
                uint32_t reqC = 0u;
                if (SetupDiGetDeviceInstanceIdW(hDev, &did, instW, 64u, &reqC)) {
                    if (WStrEq(instW, L"HTREE\\ROOT\\0")) sawRoot = true;
                    if (WContains(instW, L"PCI\\VEN_")) instOk = true;
                }
                uint32_t rType = 0u, needB = 0u;
                SetupDiGetDeviceRegistryPropertyW(hDev, &did, 1u /*SPDRP_HARDWAREID*/, &rType, nullptr, 0u, &needB);
                if (GetLastError() == 122u && needB >= 8u && rType == 7u) {
                    twoCallOk = true;
                    wchar_t hwW[64]{};
                    if (SetupDiGetDeviceRegistryPropertyW(hDev, &did, 1u, &rType, reinterpret_cast<uint8_t*>(hwW), sizeof(hwW), &needB)) {
                        if (WContains(hwW, L"PCI\\VEN_")) ++pciCnt;
                    }
                }
                char descA[64]{};
                if (!ansiPropOk && SetupDiGetDeviceRegistryPropertyA(hDev, &did, 0u /*DEVICEDESC*/, nullptr,
                                                                     reinterpret_cast<uint8_t*>(descA), sizeof(descA), &needB)) {
                    if (ContainsStr(descA, 64u, "MicaNT") || ContainsStr(descA, 64u, "Intel") || ContainsStr(descA, 64u, "NVM")) {
                        ansiPropOk = true;
                    }
                }
            }
            SetupDiDestroyDeviceInfoList(hDev);
        }

        bool ok = (devCnt >= 6u && pciCnt >= 4u && sawRoot && twoCallOk && ansiPropOk && instOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign setupapi.dll Live PCIe/ACPI DevNodes (devs=");
        AppDec(devCnt); AppStr(" pci="); AppDec(pciCnt);
        AppStr(" root="); AppDec(sawRoot ? 1u : 0u);
        AppStr(" twoCall="); AppDec(twoCallOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign setupapi.dll Device Interfaces & Class GUID Lookups
    // ------------------------------------------------------------------------
    {
        void* hIf = SetupDiGetClassDevsW(&kGuidIfaceDisk, nullptr, nullptr,
                                         micant::abi::MICA_DIGCF_PRESENT | micant::abi::MICA_DIGCF_DEVICEINTERFACE);
        bool diskWOk = false, netAOk = false;
        if (hIf != kInv) {
            Win64SpDeviceInterfaceData ifd{}; ifd.cbSize = sizeof(ifd);
            if (SetupDiEnumDeviceInterfaces(hIf, nullptr, &kGuidIfaceDisk, 0u, &ifd)) {
                uint32_t needB = 0u;
                SetupDiGetDeviceInterfaceDetailW(hIf, &ifd, nullptr, 0u, &needB, nullptr);
                Win64SpDetailW det{}; det.cbSize = 8u;
                if (GetLastError() == 122u && needB > 8u &&
                    SetupDiGetDeviceInterfaceDetailW(hIf, &ifd, &det, sizeof(det), nullptr, nullptr) &&
                    WContains(det.DevicePath, L"VEN_1B36")) {
                    diskWOk = true;
                }
            }
            Win64SpDeviceInterfaceData ifn{}; ifn.cbSize = sizeof(ifn);
            if (SetupDiEnumDeviceInterfaces(hIf, nullptr, &kGuidIfaceNet, 0u, &ifn)) {
                Win64SpDetailA detA{}; detA.cbSize = 8u;
                if (SetupDiGetDeviceInterfaceDetailA(hIf, &ifn, &detA, sizeof(detA), nullptr, nullptr) &&
                    ContainsStr(detA.DevicePath, 128u, "VEN_8086")) {
                    netAOk = true;
                }
            }
            SetupDiDestroyDeviceInfoList(hIf);
        }

        wchar_t clsName[32]{};
        uint32_t reqC = 0u;
        bool clsNameOk = (SetupDiClassNameFromGuidW(&kGuidDevClassNet, clsName, 32u, &reqC) != 0 && WStrEq(clsName, L"Net"));
        micant::abi::MicaGuid16 outG{};
        uint32_t reqG = 0u;
        bool clsGuidOk = (SetupDiClassGuidsFromNameW(L"Net", &outG, 1u, &reqG) != 0 && reqG == 1u && GuidEq(outG, kGuidDevClassNet));

        bool ok = (diskWOk && netAOk && clsNameOk && clsGuidOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign setupapi.dll Interfaces & ClassGUID (disk=");
        AppDec(diskWOk ? 1u : 0u); AppStr(" net="); AppDec(netAOk ? 1u : 0u);
        AppStr(" cls="); AppDec((clsNameOk && clsGuidOk) ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign powrprof.dll ACPI Caps, Battery, 4-Core ProcessorInfo
    // ------------------------------------------------------------------------
    {
        Win64SysPowerCaps spc{};
        bool capOk = (GetPwrCapabilities(&spc) != 0 && spc.PowerButtonPresent == 1u &&
                      spc.SystemS5 == 1u && spc.ProcessorThrottle == 1u && IsPwrShutdownAllowed() == 1u);
        Win64SysBatState sbs{};
        bool batOk = (CallNtPowerInformation(5u, nullptr, 0u, &sbs, sizeof(sbs)) == 0 && sbs.AcOnLine == 1u);
        Win64ProcPwrInfo ppi[4]{};
        bool cpuOk = (CallNtPowerInformation(11u, nullptr, 0u, ppi, sizeof(ppi)) == 0 &&
                      ppi[0].Number == 0u && ppi[3].Number == 3u && ppi[0].MaxMhz == 3200u);
        uint32_t role = PowerDeterminePlatformRole();

        bool ok = (capOk && batOk && cpuOk && role == 3u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign powrprof.dll ACPI Caps & 4-Core CPU (s5=");
        AppDec(spc.SystemS5); AppStr(" ac="); AppDec(sbs.AcOnLine);
        AppStr(" mhz="); AppDec(ppi[0].MaxMhz); AppStr(" role="); AppDec(role); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign powrprof.dll Power Schemes & AC/DC Policy Persistence
    // ------------------------------------------------------------------------
    {
        uint32_t schCnt = 0u;
        bool sawBal = false, sawHigh = false;
        for (uint32_t idx = 0u; idx < 8u; ++idx) {
            micant::abi::MicaGuid16 g{};
            uint32_t sz = sizeof(g);
            uint32_t err = PowerEnumerate(nullptr, nullptr, nullptr, 16u /*ACCESS_SCHEME*/, idx,
                                          reinterpret_cast<uint8_t*>(&g), &sz);
            if (err == 259u) break;
            if (err == 0u) {
                ++schCnt;
                wchar_t fn[48]{};
                uint32_t fnSz = sizeof(fn);
                if (PowerReadFriendlyName(nullptr, &g, nullptr, nullptr, reinterpret_cast<uint8_t*>(fn), &fnSz) == 0u) {
                    if (WStrEq(fn, L"Balanced")) sawBal = true;
                    if (WStrEq(fn, L"High performance")) sawHigh = true;
                }
            }
        }

        // Switch Balanced -> High performance -> verify -> write/read AC+DC max throttle -> restore!
        bool swOk = (PowerSetActiveScheme(nullptr, &kGuidHighPerf) == 0u);
        micant::abi::MicaGuid16* act1 = nullptr;
        if (PowerGetActiveScheme(nullptr, &act1) == 0u && act1) {
            if (!GuidEq(*act1, kGuidHighPerf)) swOk = false;
            LocalFree(act1);
        } else {
            swOk = false;
        }

        uint32_t acVal = 0u, dcVal = 0u;
        bool valOk = (PowerWriteACValueIndex(nullptr, &kGuidBalanced, &kGuidSubProc, &kGuidProcMax, 88u) == 0u &&
                      PowerReadACValueIndex(nullptr, &kGuidBalanced, &kGuidSubProc, &kGuidProcMax, &acVal) == 0u && acVal == 88u &&
                      PowerWriteDCValueIndex(nullptr, &kGuidBalanced, &kGuidSubProc, &kGuidProcMax, 66u) == 0u &&
                      PowerReadDCValueIndex(nullptr, &kGuidBalanced, &kGuidSubProc, &kGuidProcMax, &dcVal) == 0u && dcVal == 66u);
        // Restore defaults cleanly!
        PowerWriteACValueIndex(nullptr, &kGuidBalanced, &kGuidSubProc, &kGuidProcMax, 100u);
        PowerWriteDCValueIndex(nullptr, &kGuidBalanced, &kGuidSubProc, &kGuidProcMax, 100u);
        if (PowerSetActiveScheme(nullptr, &kGuidBalanced) != 0u) swOk = false;

        bool ok = (schCnt == 3u && sawBal && sawHigh && swOk && valOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign powrprof.dll Schemes & AC/DC Policy (cnt=");
        AppDec(schCnt); AppStr(" sw="); AppDec(swOk ? 1u : 0u);
        AppStr(" ac/dc="); AppDec(acVal); AppStr("/"); AppDec(dcVal); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 5: AP-Core Concurrent SetupAPI/PowrProf & Ring-0 HDEVINFO Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaPnpPwr76Telemetry tBefore{};
        QueryPnpPwr76TelemetryMica(&tBefore);

        ApPnpPwrCtx apCtx{ 0u, 0u };
        uint32_t tid = 0u;
        void* hTh = CreateThread(nullptr, 0u, ApPnpPwrWorker, &apCtx, 0u, &tid);
        if (hTh) { WaitForSingleObject(hTh, 5000u); CloseHandle(hTh); }

        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_pnp_pwr76_test.exe /devinfo-leak";
        uint32_t childExit = 0u;
        if (CreateProcessW(L"C:\\Windows\\System32\\win32_pnp_pwr76_test.exe", cmdLine,
                           nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 5000u);
            GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        micant::abi::MicaPnpPwr76Telemetry tAfter{};
        QueryPnpPwr76TelemetryMica(&tAfter);
        uint32_t reclDelta = tAfter.devInfoHandlesAutoReclaimed - tBefore.devInfoHandlesAutoReclaimed;
        bool ok = (apCtx.cpuId >= 1u && apCtx.ok == 1u && childExit == 0x7Bu &&
                   reclDelta == 2u && tAfter.devInfoHandlesActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: AP-Core PnP/Power & HDEVINFO Auto-Reclaim (apCpu=");
        AppDec(apCtx.cpuId); AppStr(" leakExit="); AppHex(childExit, 2u);
        AppStr(" recl=+"); AppDec(reclDelta); AppStr(" active="); AppDec(tAfter.devInfoHandlesActive); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 6: Unmodified Retail C++23 Hardware & Power Utility (Exit=0x76)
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
            wchar_t cmd[] = L"C:\\Windows\\System32\\unmod_pnp_pwr_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_pnp_pwr_cxx23.exe", cmd,
                               nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 10000u);
                GetExitCodeProcess(pi.hProcess, &exitCode);
                uint32_t got = 0u;
                if (ReadFile(hRd, capBuf, sizeof(capBuf) - 1u, &got, nullptr)) totalRd = got;
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }

        bool ok = (exitCode == 0x76u && totalRd > 30u &&
                   ContainsStr(capBuf, totalRd, "M76_UNMOD_CXX23:") &&
                   ContainsStr(capBuf, totalRd, "scheme=Balanced") &&
                   ContainsStr(capBuf, totalRd, "mhz=3200"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 Hardware/Power Utility (exit=");
        AppHex(exitCode, 2u); AppStr(" stdoutBytes="); AppDec(totalRd); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 240-Export WDK PnP Interface, Property & Po Callback Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaPnpPwr76WdkAuditReply r{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) req.deviceName[i] = kDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_PNPPWR76_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&r);
        req.outputLength  = sizeof(r);
        int32_t ioOk = DeviceIoControlMica(&req);

        bool ok = (ioOk != 0 && r.magic == micant::abi::MICA_PNP_PWR76_MAGIC &&
                   r.wdkTotalExports >= 240u &&
                   r.ifaceRegistered == 1u && r.ifaceEnabled == 1u && r.ifaceEnumCount >= 1u &&
                   r.devPropDescLen >= 10u && r.devPropHwIdLen >= 10u &&
                   r.poCbRegistered == 1u && r.poCbFiredCount >= 1u && r.poCbLastSchemeIdx == 0u &&
                   r.poCbUnregistered == 1u && r.poSetSysStateOk == 1u &&
                   r.rtlEqualCiOk == 1u && r.rtlEqualCsDiffOk == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 240-Export WDK PnP/Power Audit (exports=");
        AppDec(r.wdkTotalExports); AppStr(" ifCnt="); AppDec(r.ifaceEnumCount);
        AppStr(" prop="); AppDec(r.devPropDescLen); AppStr("/"); AppDec(r.devPropHwIdLen);
        AppStr(" poCb="); AppDec(r.poCbFiredCount); AppStr("/"); AppDec(r.poCbUnregistered);
        AppStr(" rtlEq="); AppDec(r.rtlEqualCiOk); AppStr("/"); AppDec(r.rtlEqualCsDiffOk); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak Milestone 76 Telemetry Seal
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaPnpPwr76Telemetry tel{};
        int32_t qOk = QueryPnpPwr76TelemetryMica(&tel);
        bool ok = (qOk != 0 && tel.magic == micant::abi::MICA_PNP_PWR76_MAGIC &&
                   tel.devInfoHandlesActive == 0u && tel.devInfoHandlesAutoReclaimed >= 2u &&
                   tel.livePnpDeviceCount >= 6u && tel.liveInterfaceCount >= 5u &&
                   tel.powerSchemeCount == 3u && tel.powerSchemeSwitches >= 2u &&
                   tel.powerCallbacksRegistered == 0u && tel.powerCallbacksFired >= 1u &&
                   tel.apPnpPwrCalls >= 2u && tel.wdkPnpPwrCalls >= 8u &&
                   tel.wdkExportCount >= 240u && tel.knownDllCount == 32u &&
                   tel.activeSchemeIndex == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M76 Telemetry (devAct=");
        AppDec(tel.devInfoHandlesActive); AppStr(" recl="); AppDec(tel.devInfoHandlesAutoReclaimed);
        AppStr(" devs/if="); AppDec(tel.livePnpDeviceCount); AppStr("/"); AppDec(tel.liveInterfaceCount);
        AppStr(" sch/sw="); AppDec(tel.powerSchemeCount); AppStr("/"); AppDec(tel.powerSchemeSwitches);
        AppStr(" poCb="); AppDec(tel.powerCallbacksRegistered); AppStr("/"); AppDec(tel.powerCallbacksFired);
        AppStr(" ap="); AppDec(tel.apPnpPwrCalls); AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(" dlls="); AppDec(tel.knownDllCount); AppStr(")\r\n");
        Flush(hOut);
    }

    AppStr("=== [MILESTONE 76] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    Flush(hOut);
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
