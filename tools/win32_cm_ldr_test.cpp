/**
 * @file win32_cm_ldr_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Configuration Manager (Cm) & PE32+
 *        Dynamic Loader (Ldr / Ps) Hardware Verification Suite (Milestone 54).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY
 * KERNEL32.dll, ADVAPI32.dll, and KERNELBASE.dll (incl. static Import-By-Ordinal
 * @102 NONAME & static Forwarded Export -> KERNEL32.dll) + real PE32+ .tls
 * IMAGE_DIRECTORY_ENTRY_TLS callback executed by ntdll.dll!LdrInitializeThunk
 * BEFORE WinMainEntry:
 *   Test 1: All 5 Canonical Binary NT regf Hives Mounted (SYSTEM, SOFTWARE, SAM,
 *           SECURITY, DEFAULT / HKCU) + Live Key Open/Query across all 5 hives.
 *   Test 2: Volatile Keys (REG_OPTION_VOLATILE, RAM-only, 0 NTFS flush), NtQueryKey,
 *           & Authentic Leaf-Only NtDeleteKey (RegDeleteKeyA).
 *   Test 3: Registry Symbolic Links (REG_OPTION_CREATE_LINK / REG_LINK transparent
 *           redirection, REG_OPTION_OPEN_LINK inspection, & 8-hop cycle guard).
 *   Test 4: Live RegNotifyChangeKeyValue (Subtree watch -> instant Ob Event signal)
 *           & Per-Key Security Descriptors (Deny-before-Allow DACL SeAccessCheck).
 *   Test 5: Ring-0 WDK CmRegisterCallbackEx / CmUnRegisterCallback (90-Export WDK):
 *           altitude-sorted 380000 -> 310000 execution & active STATUS_ACCESS_DENIED
 *           blocking of M54ProtectedRunKey!
 *   Test 6: Real PE32+ Static TLS Callback (IMAGE_DIRECTORY_ENTRY_TLS via
 *           ntdll!LdrInitializeThunk) + Static kernelbase.dll DllMain(PROCESS_ATTACH).
 *   Test 7: Real PE32+ Export Forwarding (DLL.Func) & Import-By-Ordinal (NONAME @102)
 *           verified BOTH at Ring-0 PE load time AND Ring-3 GetProcAddress!
 *   Test 8: Dynamic LoadLibraryW Refcounting (1->2), 0-Syscall GetModuleFileNameA/W,
 *           Live shlwapi.dll DllMain(DLL_PROCESS_DETACH) on FreeLibrary, & 0-Leak Audit.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cm_ldr.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/security.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t WAIT_OBJECT_0_VAL = 0x00000000u;
static constexpr uint32_t WAIT_TIMEOUT_VAL  = 0x00000102u;

static inline void* const HKEY_CURRENT_USER_P  = reinterpret_cast<void*>(0x80000001ULL);
static inline void* const HKEY_LOCAL_MACHINE_P = reinterpret_cast<void*>(0x80000002ULL);

struct RtlOsVersionInfo {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    uint16_t szCSDVersion[128];
};

// KERNEL32.dll imports (0 syscalls)
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) uint64_t GetTickCount64() noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void*    CreateEventW(void* lpAttrs, int32_t bManual, int32_t bInit, const wchar_t* lpName) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t dwMs) noexcept;
__declspec(dllimport) void*    GetModuleHandleW(const wchar_t* lpModuleName) noexcept;
__declspec(dllimport) void*    GetModuleHandleA(const char* lpModuleName) noexcept;
__declspec(dllimport) void*    LoadLibraryW(const wchar_t* lpLibFileName) noexcept;
__declspec(dllimport) int32_t  FreeLibrary(void* hLibModule) noexcept;
__declspec(dllimport) void*    GetProcAddress(void* hModule, const char* lpProcName) noexcept;
__declspec(dllimport) uint32_t GetModuleFileNameA(void* hModule, char* lpFilename, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t  QueryCmLdrTelemetryMica(micant::abi::MicaCmLdrTelemetry* outTel) noexcept;

// ADVAPI32.dll imports (0 syscalls)
__declspec(dllimport) int32_t  RegOpenKeyExA(void* hKey, const char* lpSubKey, uint32_t ulOptions, uint32_t samDesired, void** phkResult) noexcept;
__declspec(dllimport) int32_t  RegCreateKeyExA(void* hKey, const char* lpSubKey, uint32_t res, char* cls, uint32_t dwOpts, uint32_t sam, void* sa, void** phkResult, uint32_t* disp) noexcept;
__declspec(dllimport) int32_t  RegQueryValueExA(void* hKey, const char* lpValueName, uint32_t* res, uint32_t* lpType, uint8_t* lpData, uint32_t* lpcbData) noexcept;
__declspec(dllimport) int32_t  RegSetValueExA(void* hKey, const char* lpValueName, uint32_t res, uint32_t dwType, const uint8_t* lpData, uint32_t cbData) noexcept;
__declspec(dllimport) int32_t  RegCloseKey(void* hKey) noexcept;
__declspec(dllimport) int32_t  RegCreateKeyLinkMica(void* hKey, const char* lpSubKey, const char* lpTargetPath, void** phkResult, uint32_t* disp) noexcept;
__declspec(dllimport) int32_t  RegDeleteKeyA(void* hKey, const char* lpSubKey) noexcept;
__declspec(dllimport) int32_t  RegQueryInfoKeyMica(void* hKey, micant::abi::MicaCmQueryKeyReq* outInfo) noexcept;
__declspec(dllimport) int32_t  RegNotifyChangeKeyValue(void* hKey, int32_t bWatchSubtree, uint32_t dwNotifyFilter, void* hEvent, int32_t fAsync) noexcept;
__declspec(dllimport) int32_t  RegSetKeySecurityMica(void* hKey, const micant::abi::MicaSecurityDescriptor* pSd) noexcept;
__declspec(dllimport) int32_t  RegGetKeySecurityMica(void* hKey, micant::abi::MicaSecurityDescriptor* pOutSd) noexcept;

// KERNELBASE.dll static imports:
//   - KBaseGetDllMainStats (@101): named + ordinal export
//   - KBaseAddOrdinal      (@102 NONAME): authentic PE32+ static Import-By-Ordinal (IMAGE_ORDINAL_FLAG64)!
//   - KBaseGetTickCount64: authentic PE32+ static Forwarded Export -> kernel32.GetTickCount64!
__declspec(dllimport) void     KBaseGetDllMainStats(micant::abi::MicaDllMainStats* outStats) noexcept;
__declspec(dllimport) uint32_t KBaseAddOrdinal(uint32_t a, uint32_t b) noexcept;
__declspec(dllimport) uint64_t KBaseGetTickCount64() noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

// ============================================================================
// Authentic PE32+ Static TLS Directory (IMAGE_DIRECTORY_ENTRY_TLS = 9)
// Automatically discovered by Ring-0 BareMetalPeLoader & executed BEFORE
// WinMainEntry via ntdll.dll!LdrInitializeThunk!
// ============================================================================
volatile uint32_t g_tlsCallbackRan    = 0u;
volatile uint32_t g_tlsCallbackReason = 0xFFFFFFFFu;
volatile uint64_t g_tlsCallbackBase   = 0ULL;

void M54StaticTlsCallback(void* dllHandle, uint32_t reason, void* /*reserved*/) noexcept {
    g_tlsCallbackRan    = g_tlsCallbackRan + 1u;
    g_tlsCallbackReason = reason;
    g_tlsCallbackBase   = reinterpret_cast<uint64_t>(dllHandle);
}

using PeTlsCallbackFn = void (*)(void*, uint32_t, void*) noexcept;

uint32_t g_tlsIndexStorage = 0u;
uint8_t  g_tlsRawData[16]  = {0x4Du, 0x35u, 0x34u, 0u};

const PeTlsCallbackFn g_tlsCallbackArray[2] = {
    &M54StaticTlsCallback,
    nullptr
};

struct PeImageTlsDirectory64 {
    const void* startAddressOfRawData;
    const void* endAddressOfRawData;
    const void* addressOfIndex;
    const void* addressOfCallBacks;
    uint32_t    sizeOfZeroFill;
    uint32_t    characteristics;
};
static_assert(sizeof(PeImageTlsDirectory64) == 40);

// Canonical MSVC/LLVM-MinGW PE32+ TLS directory symbol recognized by ld.lld!
// Must have external linkage (`extern const`) and compile-time pointer fields
// so ld.lld emits IMAGE_DIRECTORY_ENTRY_TLS (Directory 9) + DIR64 base relocs!
__attribute__((used))
extern const PeImageTlsDirectory64 _tls_used = {
    &g_tlsRawData[0],
    &g_tlsRawData[16],
    &g_tlsIndexStorage,
    &g_tlsCallbackArray[0],
    0u,
    0u
};

} // extern "C"

namespace {

void*  g_hOut = nullptr;
char   g_lineBuf[512]{};
size_t g_lineLen = 0;

void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0) return;
    uint32_t wr = 0;
    WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
    g_lineLen = 0;
}

void printStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    for (size_t i = 0; s[i]; ++i) {
        if (g_lineLen >= sizeof(g_lineBuf) - 1u) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

void printDec(uint64_t v) noexcept {
    char buf[24];
    size_t idx = 0;
    if (v == 0) {
        buf[idx++] = '0';
    } else {
        while (v > 0 && idx < sizeof(buf)) {
            buf[idx++] = static_cast<char>('0' + (v % 10ULL));
            v /= 10ULL;
        }
    }
    char out[24];
    for (size_t i = 0; i < idx; ++i) out[i] = buf[idx - 1u - i];
    out[idx] = '\0';
    printStr(out);
}

void printHex(uint64_t v, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char out[17];
    if (digits > 16u) digits = 16u;
    for (uint32_t i = 0; i < digits; ++i) {
        uint32_t sh = (digits - 1u - i) * 4u;
        out[i] = kHex[(v >> sh) & 0xFu];
    }
    out[digits] = '\0';
    printStr(out);
}

bool cstrEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a++ != *b++) return false;
    }
    return *a == '\0' && *b == '\0';
}

bool cstrEqIgnoreCase(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b + 32) : *b;
        if (ca != cb) return false;
        ++a; ++b;
    }
    return *a == '\0' && *b == '\0';
}

void copyAscii(char* dst, const char* src, size_t cap) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i]) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

int32_t sendCmCallbackCtrl(uint32_t action, micant::abi::MicaCmCallbackCtrlReply& outRep) noexcept {
    micant::abi::MicaCmCallbackCtrlReq req{};
    req.action = action;
    memset(&outRep, 0, sizeof(outRep));

    micant::abi::MicaDeviceIoControlReq ioctl{};
    copyAscii(ioctl.deviceName, "\\Device\\MicaDiag", sizeof(ioctl.deviceName));
    ioctl.ioControlCode = micant::abi::MICA_IOCTL_DIAG_CM_CALLBACK_CTRL;
    ioctl.inputLength   = sizeof(req);
    ioctl.inputPtr      = reinterpret_cast<uint64_t>(&req);
    ioctl.outputLength  = sizeof(outRep);
    ioctl.outputPtr     = reinterpret_cast<uint64_t>(&outRep);
    return DeviceIoControlMica(&ioctl);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);

    printStr("======================================================================\r\n");
    printStr("  MicaNT Milestone 54: 100% Clean-Room NT x64 Cm + PE32+ Ldr Suite    \r\n");
    printStr("  (0-Syscall Win32 | 5 regf Hives | TLS + Forwarders + Ordinals)      \r\n");
    printStr("======================================================================\r\n");

    uint32_t passed = 0u;
    const uint32_t total = 8u;

    // ------------------------------------------------------------------------
    // Test 1: All 5 Canonical Binary NT regf Hives Mounted & Live-Queryable
    // ------------------------------------------------------------------------
    micant::abi::MicaCmLdrTelemetry tel0{};
    bool q0 = (QueryCmLdrTelemetryMica(&tel0) != 0);
    uint32_t hivesQueriedMask = 0u;
    const struct { void* root; const char* path; uint32_t expectedHive; } hiveProbes[5] = {
        { HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet", 0u },
        { HKEY_LOCAL_MACHINE_P, "SOFTWARE",       1u },
        { HKEY_LOCAL_MACHINE_P, "SAM",            2u },
        { HKEY_LOCAL_MACHINE_P, "SECURITY",       3u },
        { HKEY_CURRENT_USER_P,  "",               4u },
    };
    for (uint32_t i = 0; i < 5u; ++i) {
        void* hk = nullptr;
        if (RegOpenKeyExA(hiveProbes[i].root, hiveProbes[i].path, 0u, 0u, &hk) == 0 && hk) {
            micant::abi::MicaCmQueryKeyReq qi{};
            if (RegQueryInfoKeyMica(hk, &qi) == 0 && qi.outHiveIdx == hiveProbes[i].expectedHive) {
                hivesQueriedMask |= (1u << i);
            }
            RegCloseKey(hk);
        }
    }

    if (q0 && tel0.magic == micant::abi::MICA_CM_LDR_54_MAGIC &&
        tel0.cmLoadedHiveCount == 5u && tel0.cmLoadedHivesMask == 0x1Fu &&
        hivesQueriedMask == 0x1Fu) {
        printStr("[Test 1] PASS: 5/5 Binary regf Hives Mounted (SYSTEM/SOFTWARE/SAM/SECURITY/DEFAULT | Mask=0x1F Keys=");
        printDec(tel0.cmTotalKeys);
        printStr(" Vals=");
        printDec(tel0.cmTotalValues);
        printStr(")\r\n");
        passed++;
    } else {
        printStr("[Test 1] FAIL: 5-Hive Mount (cnt=");
        printDec(tel0.cmLoadedHiveCount);
        printStr(" mask=0x");
        printHex(tel0.cmLoadedHivesMask, 2);
        printStr(" probed=0x");
        printHex(hivesQueriedMask, 2);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Volatile Keys (0 NTFS Flush), NtQueryKey, & Leaf-Only NtDeleteKey
    // ------------------------------------------------------------------------
    uint32_t flushesBeforeVol = tel0.cmHiveFlushesTotal;
    void* hVolParent = nullptr;
    void* hVolChild  = nullptr;
    uint32_t dispP = 0u, dispC = 0u;
    int32_t rcVp = RegCreateKeyExA(
        HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54VolatileParent", 0u, nullptr,
        micant::abi::MICA_REG_OPTION_VOLATILE, micant::abi::MICA_KEY_ALL_ACCESS,
        nullptr, &hVolParent, &dispP
    );
    int32_t rcVc = (rcVp == 0 && hVolParent) ? RegCreateKeyExA(
        hVolParent, "ChildA", 0u, nullptr,
        micant::abi::MICA_REG_OPTION_VOLATILE, micant::abi::MICA_KEY_ALL_ACCESS,
        nullptr, &hVolChild, &dispC
    ) : -1;

    micant::abi::MicaCmQueryKeyReq qiVol{};
    int32_t rcQi = (hVolParent) ? RegQueryInfoKeyMica(hVolParent, &qiVol) : -1;
    if (hVolChild)  RegCloseKey(hVolChild);
    if (hVolParent) RegCloseKey(hVolParent);

    micant::abi::MicaCmLdrTelemetry telMidVol{};
    (void)QueryCmLdrTelemetryMica(&telMidVol);

    // Must refuse deleting parent while ChildA still exists!
    int32_t rcDelNonEmpty = RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54VolatileParent");
    int32_t rcDelChild    = RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54VolatileParent\\ChildA");
    int32_t rcDelParent   = RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54VolatileParent");

    micant::abi::MicaCmLdrTelemetry telPostVol{};
    (void)QueryCmLdrTelemetryMica(&telPostVol);

    if (rcVp == 0 && rcVc == 0 && dispP == 1u && rcQi == 0 &&
        qiVol.outIsVolatile == 1u && qiVol.outSubKeyCount == 1u &&
        telMidVol.cmHiveFlushesTotal == flushesBeforeVol &&
        rcDelNonEmpty != 0 && rcDelChild == 0 && rcDelParent == 0 &&
        telPostVol.cmVolatileKeysActive == 0u &&
        telPostVol.cmKeysDeletedTotal >= tel0.cmKeysDeletedTotal + 2u) {
        printStr("[Test 2] PASS: Volatile Keys (0 NTFS Flushes) + NtQueryKey + Leaf-Only NtDeleteKey (Deleted=");
        printDec(telPostVol.cmKeysDeletedTotal);
        printStr(")\r\n");
        passed++;
    } else {
        printStr("[Test 2] FAIL: Volatile/Delete (vp=");
        printDec(static_cast<uint32_t>(rcVp));
        printStr(" vc=");
        printDec(static_cast<uint32_t>(rcVc));
        printStr(" nonEmp=");
        printDec(static_cast<uint32_t>(rcDelNonEmpty));
        printStr(" dc=");
        printDec(static_cast<uint32_t>(rcDelChild));
        printStr(" dp=");
        printDec(static_cast<uint32_t>(rcDelParent));
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Registry Symbolic Links (REG_LINK) + 8-Hop Cycle Guard
    // ------------------------------------------------------------------------
    void* hLinkTgt = nullptr;
    void* hSymLink = nullptr;
    uint32_t d1 = 0u, d2 = 0u;
    int32_t rcLt = RegCreateKeyExA(
        HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54LinkTarget", 0u, nullptr,
        micant::abi::MICA_REG_OPTION_VOLATILE, micant::abi::MICA_KEY_ALL_ACCESS,
        nullptr, &hLinkTgt, &d1
    );
    const char tagStr[] = "M54-Symlink-OK";
    int32_t rcSv = (rcLt == 0 && hLinkTgt)
        ? RegSetValueExA(hLinkTgt, "TargetTag", 0u, 1u, reinterpret_cast<const uint8_t*>(tagStr), sizeof(tagStr))
        : -1;
    if (hLinkTgt) RegCloseKey(hLinkTgt);

    int32_t rcSl = RegCreateKeyLinkMica(
        HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54SymLink",
        "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\M54LinkTarget",
        &hSymLink, &d2
    );
    if (hSymLink) RegCloseKey(hSymLink);

    // Follow symlink transparently and read TargetTag!
    char readBack[48]{};
    uint32_t rbLen = sizeof(readBack);
    uint32_t rbType = 0u;
    void* hFollowed = nullptr;
    int32_t rcFol = RegOpenKeyExA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54SymLink", 0u, 0u, &hFollowed);
    int32_t rcQry = (rcFol == 0 && hFollowed)
        ? RegQueryValueExA(hFollowed, "TargetTag", nullptr, &rbType, reinterpret_cast<uint8_t*>(readBack), &rbLen)
        : -1;
    if (hFollowed) RegCloseKey(hFollowed);

    // Open with REG_OPTION_OPEN_LINK to inspect the symlink itself
    void* hRawLink = nullptr;
    micant::abi::MicaCmQueryKeyReq qiLink{};
    int32_t rcOpenRaw = RegOpenKeyExA(
        HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54SymLink",
        micant::abi::MICA_REG_OPTION_OPEN_LINK, micant::abi::MICA_KEY_READ, &hRawLink
    );
    int32_t rcQiLink = (rcOpenRaw == 0 && hRawLink) ? RegQueryInfoKeyMica(hRawLink, &qiLink) : -1;
    if (hRawLink) RegCloseKey(hRawLink);

    // Cycle guard: LoopA -> LoopB -> LoopA must cleanly fail!
    void* hLa = nullptr; void* hLb = nullptr;
    (void)RegCreateKeyLinkMica(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54LoopA", "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\M54LoopB", &hLa, &d1);
    (void)RegCreateKeyLinkMica(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54LoopB", "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\M54LoopA", &hLb, &d2);
    if (hLa) RegCloseKey(hLa);
    if (hLb) RegCloseKey(hLb);
    void* hCycle = nullptr;
    int32_t rcCycle = RegOpenKeyExA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54LoopA", 0u, 0u, &hCycle);
    if (hCycle) RegCloseKey(hCycle);

    // Cleanup all symlink keys
    (void)RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54LoopA");
    (void)RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54LoopB");
    (void)RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54SymLink");
    (void)RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54LinkTarget");

    if (rcLt == 0 && rcSv == 0 && rcSl == 0 && rcFol == 0 && rcQry == 0 &&
        cstrEq(readBack, "M54-Symlink-OK") &&
        rcOpenRaw == 0 && rcQiLink == 0 && qiLink.outIsSymlink == 1u &&
        rcCycle != 0) {
        printStr("[Test 3] PASS: Registry Symlinks (REG_LINK Redirect='M54-Symlink-OK' OpenLink=1 CycleGuard=Blocked)\r\n");
        passed++;
    } else {
        printStr("[Test 3] FAIL: Registry Symlinks (sl=");
        printDec(static_cast<uint32_t>(rcSl));
        printStr(" fol=");
        printDec(static_cast<uint32_t>(rcFol));
        printStr(" qry=");
        printDec(static_cast<uint32_t>(rcQry));
        printStr(" isSym=");
        printDec(qiLink.outIsSymlink);
        printStr(" cyc=");
        printDec(static_cast<uint32_t>(rcCycle));
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Live RegNotifyChangeKeyValue + Per-Key Security Descriptor DACL
    // ------------------------------------------------------------------------
    void* hWatchRoot = nullptr;
    void* hSubKey    = nullptr;
    int32_t rcWr = RegCreateKeyExA(
        HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54WatchRoot", 0u, nullptr,
        micant::abi::MICA_REG_OPTION_VOLATILE, micant::abi::MICA_KEY_ALL_ACCESS,
        nullptr, &hWatchRoot, &d1
    );
    void* hEvt = CreateEventW(nullptr, 1, 0, nullptr);
    int32_t rcNotif = (rcWr == 0 && hWatchRoot && hEvt)
        ? RegNotifyChangeKeyValue(
              hWatchRoot, 1,
              micant::abi::MICA_REG_NOTIFY_CHANGE_NAME | micant::abi::MICA_REG_NOTIFY_CHANGE_LAST_SET,
              hEvt, 1)
        : -1;
    uint32_t waitBefore = hEvt ? WaitForSingleObject(hEvt, 0u) : 0xFFFFFFFFu;

    // Mutate a subtree child -> must signal hEvt immediately!
    int32_t rcSub = (rcWr == 0 && hWatchRoot) ? RegCreateKeyExA(
        hWatchRoot, "Sub1", 0u, nullptr,
        micant::abi::MICA_REG_OPTION_VOLATILE, micant::abi::MICA_KEY_ALL_ACCESS,
        nullptr, &hSubKey, &d2
    ) : -1;
    uint32_t waitAfter = hEvt ? WaitForSingleObject(hEvt, 0u) : 0xFFFFFFFFu;

    // Attach Deny-KEY_SET_VALUE custom Security Descriptor to Sub1 and verify SeAccessCheck!
    micant::abi::MicaSecurityDescriptor denyWriteSd{};
    denyWriteSd.revision              = 1u;
    denyWriteSd.control               = micant::abi::MICA_SE_DACL_PRESENT;
    denyWriteSd.ownerSid              = micant::abi::makeWorldSid();
    denyWriteSd.groupSid              = micant::abi::makeWorldSid();
    denyWriteSd.mandatoryIntegrityRid = micant::abi::MICA_SECURITY_MANDATORY_LOW_RID;
    denyWriteSd.dacl.aceCount         = 2u;
    denyWriteSd.dacl.aces[0].aceType    = micant::abi::MICA_ACCESS_DENIED_ACE_TYPE;
    denyWriteSd.dacl.aces[0].accessMask = micant::abi::MICA_KEY_SET_VALUE;
    denyWriteSd.dacl.aces[0].sid        = micant::abi::makeWorldSid();
    denyWriteSd.dacl.aces[1].aceType    = micant::abi::MICA_ACCESS_ALLOWED_ACE_TYPE;
    denyWriteSd.dacl.aces[1].accessMask = micant::abi::MICA_KEY_READ | micant::abi::MICA_ACCESS_WRITE_DAC | micant::abi::MICA_KEY_DELETE;
    denyWriteSd.dacl.aces[1].sid        = micant::abi::makeWorldSid();

    int32_t rcSetSd = hSubKey ? RegSetKeySecurityMica(hSubKey, &denyWriteSd) : -1;
    micant::abi::MicaSecurityDescriptor readSd{};
    int32_t rcGetSd = hSubKey ? RegGetKeySecurityMica(hSubKey, &readSd) : -1;
    uint32_t dwVal = 0x12345678u;
    int32_t rcWriteDenied = hSubKey
        ? RegSetValueExA(hSubKey, "ShouldBlock", 0u, 4u, reinterpret_cast<const uint8_t*>(&dwVal), sizeof(dwVal))
        : 0;

    if (hSubKey)    RegCloseKey(hSubKey);
    if (hWatchRoot) RegCloseKey(hWatchRoot);
    if (hEvt)       CloseHandle(hEvt);
    (void)RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54WatchRoot\\Sub1");
    (void)RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54WatchRoot");

    if (rcNotif == 0 && rcSub == 0 &&
        waitBefore == WAIT_TIMEOUT_VAL && waitAfter == WAIT_OBJECT_0_VAL &&
        rcSetSd == 0 && rcGetSd == 0 && readSd.dacl.aceCount == 2u &&
        rcWriteDenied == 5) {
        printStr("[Test 4] PASS: RegNotifyChangeKeyValue (Subtree Event Signaled) + Per-Key DACL (Write Denied Err=5)\r\n");
        passed++;
    } else {
        printStr("[Test 4] FAIL: Notify/KeySD (not=");
        printDec(static_cast<uint32_t>(rcNotif));
        printStr(" wb=");
        printDec(waitBefore);
        printStr(" wa=");
        printDec(waitAfter);
        printStr(" sd=");
        printDec(static_cast<uint32_t>(rcSetSd));
        printStr(" wd=");
        printDec(static_cast<uint32_t>(rcWriteDenied));
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Ring-0 WDK CmRegisterCallbackEx / CmUnRegisterCallback (90 WDK!)
    // ------------------------------------------------------------------------
    micant::abi::MicaCmCallbackCtrlReply cmArm{}, cmStat{}, cmDisarm{};
    int32_t okArm = sendCmCallbackCtrl(1u, cmArm);

    void* hAllow = nullptr;
    int32_t rcAllow = RegCreateKeyExA(
        HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54AllowedKey", 0u, nullptr,
        micant::abi::MICA_REG_OPTION_VOLATILE, micant::abi::MICA_KEY_ALL_ACCESS,
        nullptr, &hAllow, &d1
    );
    if (hAllow) RegCloseKey(hAllow);

    void* hBlockedKey = nullptr;
    int32_t rcBlockedKey = RegCreateKeyExA(
        HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54ProtectedRunKey", 0u, nullptr,
        micant::abi::MICA_REG_OPTION_VOLATILE, micant::abi::MICA_KEY_ALL_ACCESS,
        nullptr, &hBlockedKey, &d2
    );
    if (hBlockedKey) RegCloseKey(hBlockedKey);

    int32_t okStat = sendCmCallbackCtrl(2u, cmStat);
    (void)RegDeleteKeyA(HKEY_LOCAL_MACHINE_P, "SYSTEM\\CurrentControlSet\\M54AllowedKey");
    int32_t okDisarm = sendCmCallbackCtrl(3u, cmDisarm);
    uint32_t myPid = GetCurrentProcessId();

    if (okArm != 0 && okStat != 0 && okDisarm != 0 &&
        cmArm.magic == 0x434D3534u && cmArm.armed == 2u &&
        rcAllow == 0 && rcBlockedKey == 5 &&
        cmStat.altitudeOrderOk == 1u && cmStat.blockedOps >= 1u &&
        cmStat.lastBlockedPid == myPid && cmStat.exportsTested == 2u &&
        cmDisarm.armed == 0u) {
        printStr("[Test 5] PASS: Ring-0 CmRegisterCallbackEx (Alt 380k->310k OK | Blocked=1 PID=");
        printDec(cmStat.lastBlockedPid);
        printStr(" Err=5 | 90 WDK Exports)\r\n");
        passed++;
    } else {
        printStr("[Test 5] FAIL: CmRegisterCallbackEx (arm=");
        printDec(cmArm.armed);
        printStr(" alw=");
        printDec(static_cast<uint32_t>(rcAllow));
        printStr(" blk=");
        printDec(static_cast<uint32_t>(rcBlockedKey));
        printStr(" ord=");
        printDec(cmStat.altitudeOrderOk);
        printStr(" cnt=");
        printDec(cmStat.blockedOps);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: Real PE32+ Static TLS Callback & Static kernelbase.dll DllMain
    // ------------------------------------------------------------------------
    void* hExeBase = GetModuleHandleW(nullptr);
    void* hKBase   = GetModuleHandleW(L"kernelbase.dll");
    micant::abi::MicaDllMainStats kbStats{};
    KBaseGetDllMainStats(&kbStats);

    if (g_tlsCallbackRan == 1u &&
        g_tlsCallbackReason == micant::abi::MICA_DLL_PROCESS_ATTACH &&
        g_tlsCallbackBase == reinterpret_cast<uint64_t>(hExeBase) &&
        tel0.ldrExeTlsCallbacksVa != 0ULL &&
        hKBase != nullptr &&
        kbStats.magic == 0x4B423534u &&
        kbStats.attachCount == 1u &&
        kbStats.lastReason == micant::abi::MICA_DLL_PROCESS_ATTACH &&
        kbStats.lastModuleBase == reinterpret_cast<uint64_t>(hKBase)) {
        printStr("[Test 6] PASS: PE32+ Static TLS Callback (TLS_VA=0x");
        printHex(tel0.ldrExeTlsCallbacksVa, 12);
        printStr(" Ran=1 Reason=1) + kernelbase.dll DllMain(Attach=1)\r\n");
        passed++;
    } else {
        printStr("[Test 6] FAIL: PE32+ TLS/DllMain (tlsRan=");
        printDec(g_tlsCallbackRan);
        printStr(" tlsRsn=");
        printDec(g_tlsCallbackReason);
        printStr(" tlsVa=0x");
        printHex(tel0.ldrExeTlsCallbacksVa, 12);
        printStr(" kbAtt=");
        printDec(kbStats.attachCount);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: PE32+ Forwarded Exports (DLL.Func) & Import-By-Ordinal (NONAME @102)
    // ------------------------------------------------------------------------
    uint64_t tFwdStatic = KBaseGetTickCount64();
    uint64_t tDirect    = GetTickCount64();
    uint32_t ordStatic  = KBaseAddOrdinal(42u, 7u); // 42 * 1000 + 7 + 54 = 42061

    using GetPidFn   = uint32_t (*)() noexcept;
    using RtlVerFn   = uint64_t (*)(RtlOsVersionInfo*) noexcept;
    using AddOrdFn   = uint32_t (*)(uint32_t, uint32_t) noexcept;

    auto pFwdPid = reinterpret_cast<GetPidFn>(GetProcAddress(hKBase, "KBaseGetCurrentProcessId"));
    auto pFwdVer = reinterpret_cast<RtlVerFn>(GetProcAddress(hKBase, "KBaseRtlGetVersion"));
    auto pOrd102 = reinterpret_cast<AddOrdFn>(GetProcAddress(hKBase, reinterpret_cast<const char*>(static_cast<uintptr_t>(102u))));
    void* pNoName = GetProcAddress(hKBase, "KBaseAddOrdinal"); // MUST be nullptr (NONAME)!

    uint32_t dynPid = pFwdPid ? pFwdPid() : 0u;
    RtlOsVersionInfo ver{};
    ver.dwOSVersionInfoSize = sizeof(ver);
    uint64_t verSt = pFwdVer ? pFwdVer(&ver) : 1ULL;
    uint32_t ordDyn = pOrd102 ? pOrd102(13u, 5u) : 0u; // 13 * 1000 + 5 + 54 = 13059

    if (tFwdStatic > 0ULL && tDirect >= tFwdStatic &&
        ordStatic == 42061u &&
        tel0.ldrForwardedExportsResolved >= 1u &&
        tel0.ldrOrdinalImportsResolved >= 1u &&
        dynPid == myPid &&
        verSt == 0ULL && ver.dwMajorVersion == 10u &&
        ordDyn == 13059u && pNoName == nullptr) {
        printStr("[Test 7] PASS: PE32+ Forwarders (Static+Dyn PID=");
        printDec(dynPid);
        printStr(" NT=");
        printDec(ver.dwMajorVersion);
        printStr(") + Ordinals (@102 NONAME=");
        printDec(ordStatic);
        printStr("/");
        printDec(ordDyn);
        printStr(")\r\n");
        passed++;
    } else {
        printStr("[Test 7] FAIL: Forwarders/Ordinals (ordS=");
        printDec(ordStatic);
        printStr(" ordD=");
        printDec(ordDyn);
        printStr(" pid=");
        printDec(dynPid);
        printStr(" ver=");
        printDec(ver.dwMajorVersion);
        printStr(" fwdCnt=");
        printDec(tel0.ldrForwardedExportsResolved);
        printStr(" ordCnt=");
        printDec(tel0.ldrOrdinalImportsResolved);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Dynamic LoadLibraryW Refcounting, GetModuleFileNameA,
    //         shlwapi.dll DllMain(DLL_PROCESS_DETACH) on FreeLibrary, & 0-Leak Audit
    // ------------------------------------------------------------------------
    volatile uint32_t shlwDetachCount = 0u;
    void* hShlw1 = LoadLibraryW(L"shlwapi.dll");
    void* hShlw2 = LoadLibraryW(L"shlwapi.dll");

    using GetShlwStatsFn = void (*)(micant::abi::MicaDllMainStats*) noexcept;
    using SetDetObsFn    = void (*)(volatile uint32_t*) noexcept;
    auto pShlwStats = hShlw1 ? reinterpret_cast<GetShlwStatsFn>(GetProcAddress(hShlw1, "ShlwapiGetDllMainStats")) : nullptr;
    auto pSetObs    = hShlw1 ? reinterpret_cast<SetDetObsFn>(GetProcAddress(hShlw1, "ShlwapiSetDetachObserver")) : nullptr;

    micant::abi::MicaDllMainStats shlwStats{};
    if (pShlwStats) pShlwStats(&shlwStats);
    if (pSetObs)    pSetObs(&shlwDetachCount);

    char modPath[128]{};
    uint32_t modPathLen = hShlw1 ? GetModuleFileNameA(hShlw1, modPath, sizeof(modPath)) : 0u;

    // 1st FreeLibrary: refcount 2 -> 1 (must stay loaded, NO detach!)
    int32_t fl1 = hShlw2 ? FreeLibrary(hShlw2) : 0;
    uint32_t detAfter1 = shlwDetachCount;
    void* stillLoaded = GetModuleHandleA("shlwapi.dll");

    // 2nd FreeLibrary: refcount 1 -> 0 (must call DllMain(DETACH) & unload!)
    int32_t fl2 = hShlw1 ? FreeLibrary(hShlw1) : 0;
    uint32_t detAfter2 = shlwDetachCount;
    void* afterUnload = GetModuleHandleA("shlwapi.dll");

    // Clean reload & final unload cycle
    void* hShlw3 = LoadLibraryW(L"shlwapi.dll");
    auto pSetObs3 = hShlw3 ? reinterpret_cast<SetDetObsFn>(GetProcAddress(hShlw3, "ShlwapiSetDetachObserver")) : nullptr;
    if (pSetObs3) pSetObs3(&shlwDetachCount);
    int32_t fl3 = hShlw3 ? FreeLibrary(hShlw3) : 0;

    micant::abi::MicaCmLdrTelemetry telEnd{};
    bool qEnd = (QueryCmLdrTelemetryMica(&telEnd) != 0);

    if (hShlw1 != nullptr && hShlw1 == hShlw2 &&
        shlwStats.magic == 0x53483534u && shlwStats.attachCount == 1u &&
        modPathLen > 0u && cstrEqIgnoreCase(modPath, "C:\\Windows\\System32\\shlwapi.dll") &&
        fl1 != 0 && detAfter1 == 0u && stillLoaded == hShlw1 &&
        fl2 != 0 && detAfter2 == 1u && afterUnload == nullptr &&
        hShlw3 != nullptr && fl3 != 0 && shlwDetachCount == 2u &&
        qEnd && telEnd.wdkExportsTotal == 90u &&
        telEnd.cmRegisteredCallbacks == 0u &&
        telEnd.cmActiveNotifyWatchers == 0u &&
        telEnd.cmCustomSdKeysActive == 0u &&
        telEnd.cmVolatileKeysActive == 0u &&
        telEnd.cmSymlinkKeysActive == 0u &&
        telEnd.cmActiveKeyHandles == 0u) {
        printStr("[Test 8] PASS: Dynamic Ldr Refcount+DllMain(Detach=2) + Zero-Leak 90-WDK Audit (Path=");
        printStr(modPath);
        printStr(")\r\n");
        passed++;
    } else {
        printStr("[Test 8] FAIL: Dynamic Ldr/Zero-Leak (h1=");
        printHex(reinterpret_cast<uint64_t>(hShlw1), 12);
        printStr(" att=");
        printDec(shlwStats.attachCount);
        printStr(" det1=");
        printDec(detAfter1);
        printStr(" det2=");
        printDec(detAfter2);
        printStr(" det3=");
        printDec(shlwDetachCount);
        printStr(" hAct=");
        printDec(telEnd.cmActiveKeyHandles);
        printStr(" cb=");
        printDec(telEnd.cmRegisteredCallbacks);
        printStr(")\r\n");
    }

    printStr("======================================================================\r\n");
    printStr("  Milestone 54 Cm + PE32+ Ldr Suite: ");
    printDec(passed);
    printStr("/");
    printDec(total);
    printStr(passed == total ? " ALL PASS!\r\n" : " FAILED!\r\n");
    printStr("======================================================================\r\n");
    flushLine();
    ExitProcess(passed == total ? 0u : 1u);
}
