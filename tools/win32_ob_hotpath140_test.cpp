// ============================================================================
// MicaNT: Milestone 140 — Pillar 6 (Object Manager, Sync, IPC & SRM)
//         True 100% Live Hot-Path Ring-3 Verification Suite
// (tools/win32_ob_hotpath140_test.cpp)
//
// Pure 0-Syscall Freestanding Win32 PE32+ executable importing ONLY
// KERNEL32.dll + ADVAPI32.dll:
//   Test 1: Unified Kernel Object Namespace (\RPC Control, \KnownDlls, \??)
//   Test 2: Live SRM LowBox / AppContainer Child-Process Enforcement
//           (real isolated-CR3 child spawned via CreateProcessAsUserW!)
//   Test 3: True 2-Process Cross-CR3 Zero-Copy ALPC Physical Section Sharing
//           (same PFN mapped in Parent CR3 & Child CR3, zero memcpy, 0 leaks!)
//   Test 4: Live Multi-Core Blocking WaitOnAddress + WakeByAddressSingle & All
//           (3 AP Ring-3 worker threads parked in kernel wait queue!)
//   Test 5: LowBox Token Zero-Leak & Unified Namespace Telemetry Verification
//   Test 6: Live 752-WDK Ob/SRM Audit via \Device\MicaDiag (748 IAT!)
//   Test 7: Cross-CR3 Zero-Leak & \RPC Control Namespace Hygiene
//   Test 8: 4-Core AP Concurrency & WDK 752 Seal
//
// Clean-Room ISO C++23. Zero direct syscalls, zero proprietary headers.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/ob_hotpath140.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ            = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE           = 0x40000000u;
static constexpr uint32_t FILE_SHARE_RW           = 0x00000003u;
static constexpr uint32_t CREATE_ALWAYS           = 2u;
static constexpr uint32_t OPEN_EXISTING           = 3u;
static constexpr uint32_t FILE_ATTR_NORMAL        = 0x80u;
static constexpr uint32_t INFINITE_MS             = 0xFFFFFFFFu;
static constexpr uint32_t ERROR_ACCESS_DENIED_VAL = 5u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

using ThreadStartFn = uint32_t (*)(void*);

// KERNEL32.dll dynamic imports (0 direct syscalls!)
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t n, uint32_t* wr, void* ov) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* buf, uint32_t n, uint32_t* rd, void* ov) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     DeleteFileW(const wchar_t* name) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* h) noexcept;
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) void*       GetCurrentThread() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMs) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) void*       CreateThread(void* sa, size_t stackSz, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* outTid) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) uint64_t    SetThreadAffinityMask(void* hThread, uint64_t mask) noexcept;
__declspec(dllimport) void*       CreateEventW(void* sa, int32_t manualReset, int32_t initState, const wchar_t* name) noexcept;
__declspec(dllimport) void*       OpenEventW(uint32_t desiredAccess, int32_t inherit, const wchar_t* name) noexcept;
__declspec(dllimport) int32_t     SetEvent(void* hEvent) noexcept;
__declspec(dllimport) int32_t     WaitOnAddress(volatile void* addr, void* cmpAddr, size_t addrSize, uint32_t ms) noexcept;
__declspec(dllimport) void        WakeByAddressSingle(void* addr) noexcept;
__declspec(dllimport) void        WakeByAddressAll(void* addr) noexcept;
__declspec(dllimport) void*       OpenDirectoryObjectMica(const char* path, uint32_t desiredAccess) noexcept;
__declspec(dllimport) int32_t     QueryDirectoryObjectMica(void* hDir, micant::abi::MicaDirectoryQueryResp* outResp) noexcept;
__declspec(dllimport) void*       OpenSymbolicLinkObjectMica(const char* path, uint32_t desiredAccess) noexcept;
__declspec(dllimport) int32_t     QuerySymbolicLinkObjectMica(void* hLink, char* outTarget, uint32_t targetCap) noexcept;
__declspec(dllimport) int32_t     AlpcCreatePortMica(micant::abi::MicaAlpcCreatePortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcConnectPortMica(micant::abi::MicaAlpcConnectPortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcAcceptConnectPortMica(micant::abi::MicaAlpcAcceptPortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcSendWaitReceivePortMica(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     CreateLowBoxToken140Mica(micant::abi::MicaCreateLowBoxToken140Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t     AlpcCreatePortSection140Mica(micant::abi::MicaAlpcPortSection140Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t     AlpcCreateSectionView140Mica(micant::abi::MicaAlpcPortSection140Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t     AlpcDeleteSectionView140Mica(micant::abi::MicaAlpcPortSection140Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t     QueryObHotPath140Mica(micant::abi::MicaObHotPath140Telemetry* outTel, uint32_t outLen) noexcept;

// ADVAPI32.dll dynamic imports
__declspec(dllimport) int32_t     OpenProcessToken(void* proc, uint32_t acc, void** outTok) noexcept;
__declspec(dllimport) int32_t     CreateProcessAsUserW(void* hToken, const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = reinterpret_cast<volatile uint8_t*>(dst);
    const uint8_t* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static char g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (g_lineLen == 0u) return;
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t wr = 0u;
    WriteFile(hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
    g_lineLen = 0u;
}

static void printStr(const char* s) noexcept {
    if (!s) return;
    for (size_t i = 0; s[i]; ++i) {
        if (g_lineLen + 1 >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printDec(uint64_t v) noexcept {
    char tmp[24]{};
    int n = 0;
    if (v == 0ULL) tmp[n++] = '0';
    else { while (v > 0ULL && n < 23) { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } }
    char rev[24]{};
    for (int i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    printStr(rev);
}

static void printHex64(uint64_t v) noexcept {
    static const char* H = "0123456789ABCDEF";
    char buf[20]{};
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; ++i) buf[2 + i] = H[(v >> ((15 - i) * 4)) & 0xFULL];
    buf[18] = '\0';
    printStr(buf);
}

static bool validHandle(void* h) noexcept {
    return h != nullptr && h != reinterpret_cast<void*>(-1);
}

static char toLowerCh(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static bool eqICase(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) { if (toLowerCh(*a++) != toLowerCh(*b++)) return false; }
    return *a == '\0' && *b == '\0';
}

static bool containsSub(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

static void copyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

struct AlpcSecOfferPayload {
    uint64_t sectionHandle;
    uint64_t parentPhys0;
    uint64_t parentCr3;
};

struct AlpcSecDonePayload {
    uint64_t childPhys0;
    uint64_t childCr3;
    uint32_t readPatternOk;
    uint32_t reserved;
};

static constexpr uint64_t kTestPkgHash = 0x140A99C0FFEE0001ULL;
static constexpr uint64_t kTestCapMask = micant::abi::MICA_CAP_PACKAGE_STORAGE | micant::abi::MICA_CAP_SHARED_USER_DATA;

// ============================================================================
// Isolated-CR3 Child Mode 1: Real LowBox / AppContainer Process
// ============================================================================
static uint32_t runLowBoxChild() noexcept {
    uint32_t failMask = 0u;

    // 1. Verify our own live LowBox Primary Token metadata from Ring-0 SRM!
    micant::abi::MicaObHotPath140Telemetry tel{};
    if (QueryObHotPath140Mica(&tel, sizeof(tel)) == 0 ||
        tel.callerIsLowBox != 1u ||
        tel.callerIntegrityRid != micant::abi::MICA_SECURITY_MANDATORY_LOW_RID ||
        tel.callerPackageSidHash != kTestPkgHash ||
        tel.callerCapabilityMask != kTestCapMask) {
        failMask |= 1u;
    }

    // 2. Attempt to read High-IL secret file -> MUST be DENIED by live Ring-0 NtCreateFile LowBox check!
    void* hSec = CreateFileW(L"C:\\m140_high_secret.txt", GENERIC_READ, FILE_SHARE_RW,
                             nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
    uint32_t secErr = GetLastError();
    if (validHandle(hSec)) {
        CloseHandle(hSec);
        failMask |= 2u;
    } else if (secErr != ERROR_ACCESS_DENIED_VAL) {
        failMask |= 2u;
    }

    // 3. Attempt to open High-IL named kernel event -> MUST be DENIED by live Ring-0 Ob openNamedObject!
    void* hHighEv = OpenEventW(0x00100002u, 0, L"Global\\M140_HighIL_Event");
    uint32_t evErr = GetLastError();
    if (hHighEv != nullptr) {
        CloseHandle(hHighEv);
        failMask |= 4u;
    } else if (evErr != ERROR_ACCESS_DENIED_VAL) {
        failMask |= 4u;
    }

    // 4. Write to authorized package container file -> MUST SUCCEED (holds MICA_CAP_PACKAGE_STORAGE)!
    void* hPkg = CreateFileW(L"C:\\m140_pkg_ok.txt", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW,
                             nullptr, CREATE_ALWAYS, FILE_ATTR_NORMAL, nullptr);
    if (!validHandle(hPkg)) {
        failMask |= 8u;
    } else {
        const char msg[] = "M140_LOWBOX_PKG_OK";
        uint32_t wr = 0u;
        if (WriteFile(hPkg, msg, 18u, &wr, nullptr) == 0 || wr != 18u) failMask |= 8u;
        CloseHandle(hPkg);
    }

    // 5. Open & signal authorized package-scoped kernel event -> MUST SUCCEED (holds MICA_CAP_SHARED_USER_DATA)!
    void* hPkgEv = OpenEventW(0x00100002u, 0, L"Global\\M140_Pkg_Allow_Event");
    if (!hPkgEv) {
        failMask |= 16u;
    } else {
        (void)SetEvent(hPkgEv);
        CloseHandle(hPkgEv);
    }

    return failMask;
}

// ============================================================================
// Isolated-CR3 Child Mode 2: Real Cross-CR3 Zero-Copy ALPC Client Process
// ============================================================================
static uint32_t runAlpcZeroCopyChild() noexcept {
    micant::abi::MicaAlpcConnectPortReq cReq{};
    copyStr(cReq.portName, sizeof(cReq.portName), "\\RPC Control\\M140_ZeroCopyPort");
    char hello[16] = "HELLO140";
    cReq.connectDataVa  = reinterpret_cast<uint64_t>(hello);
    cReq.connectDataLen = 8u;
    if (AlpcConnectPortMica(&cReq) == 0 || cReq.outClientPortHandle == 0ULL) return 1u;

    uint64_t hCli = cReq.outClientPortHandle;

    // 1. Atomic Request/Reply to receive Server's ALPC Port Section handle + Parent PA/CR3
    micant::abi::MicaAlpcMessagePacket tx1{};
    micant::abi::MicaAlpcMessagePacket rx1{};
    copyStr(reinterpret_cast<char*>(tx1.data), sizeof(tx1.data), "GET_SEC");
    tx1.header.dataLength = 7u;
    micant::abi::MicaAlpcSendWaitRecvReq swr1{};
    swr1.portHandle   = hCli;
    swr1.sendPacketVa = reinterpret_cast<uint64_t>(&tx1);
    swr1.recvPacketVa = reinterpret_cast<uint64_t>(&rx1);
    if (AlpcSendWaitReceivePortMica(&swr1) == 0 || rx1.header.dataLength < sizeof(AlpcSecOfferPayload)) {
        CloseHandle(reinterpret_cast<void*>(hCli));
        return 2u;
    }

    AlpcSecOfferPayload offer{};
    memcpy(&offer, rx1.data, sizeof(offer));

    // 2. Map the EXACT SAME physical 4 KiB PFN into Child's completely isolated CR3!
    micant::abi::MicaAlpcPortSection140Req vReq{};
    vReq.portHandle    = hCli;
    vReq.sectionHandle = offer.sectionHandle;
    if (AlpcCreateSectionView140Mica(&vReq, sizeof(vReq)) == 0 || vReq.viewBaseVa == 0ULL) {
        CloseHandle(reinterpret_cast<void*>(hCli));
        return 3u;
    }

    bool samePhysDiffCr3 = (vReq.outPhysAddr0 != 0ULL) &&
                           (vReq.outPhysAddr0 == offer.parentPhys0) &&
                           (vReq.outCr3Phys != 0ULL) &&
                           (vReq.outCr3Phys != offer.parentCr3);

    auto* words = reinterpret_cast<volatile uint32_t*>(vReq.viewBaseVa);
    bool readOk = true;
    for (uint32_t i = 0u; i < 512u; ++i) {
        if (words[i] != (0x140A0000u ^ i)) { readOk = false; break; }
    }
    // Mutate upper half [2048..4095] directly in Child's CR3 VA -> ZERO MEMCPY visible in Parent CR3!
    for (uint32_t i = 0u; i < 512u; ++i) {
        words[512u + i] = (0x140B0000u ^ i);
    }

    // Unmap Child's view cleanly (leave section handle open for Parent to close)
    micant::abi::MicaAlpcPortSection140Req delReq{};
    delReq.viewBaseVa = vReq.viewBaseVa;
    delReq.flags      = 0u;
    (void)AlpcDeleteSectionView140Mica(&delReq, sizeof(delReq));

    // 3. Notify Parent with Child's PA/CR3 verification proof
    AlpcSecDonePayload done{};
    done.childPhys0    = vReq.outPhysAddr0;
    done.childCr3      = vReq.outCr3Phys;
    done.readPatternOk = (samePhysDiffCr3 && readOk) ? 1u : 0u;

    micant::abi::MicaAlpcMessagePacket tx2{};
    micant::abi::MicaAlpcMessagePacket rx2{};
    memcpy(tx2.data, &done, sizeof(done));
    tx2.header.dataLength = sizeof(done);
    micant::abi::MicaAlpcSendWaitRecvReq swr2{};
    swr2.portHandle   = hCli;
    swr2.sendPacketVa = reinterpret_cast<uint64_t>(&tx2);
    swr2.recvPacketVa = reinterpret_cast<uint64_t>(&rx2);
    (void)AlpcSendWaitReceivePortMica(&swr2);

    CloseHandle(reinterpret_cast<void*>(hCli));
    return (samePhysDiffCr3 && readOk) ? 0u : 4u;
}

// ============================================================================
// Multi-Core AP Worker for Test 4: Blocking WaitOnAddress Single & All
// ============================================================================
static volatile uint32_t g_futexWord   = 0u;
static volatile uint32_t g_parkedReady = 0u;
static volatile uint32_t g_wokenCount  = 0u;

static uint32_t FutexApWorker(void* param) noexcept {
    uint32_t coreIdx = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(param));
    (void)SetThreadAffinityMask(GetCurrentThread(), 1ULL << coreIdx);
    __atomic_add_fetch(&g_parkedReady, 1u, __ATOMIC_RELEASE);
    uint32_t expected = 0u;
    int32_t ok = WaitOnAddress(&g_futexWord, &expected, sizeof(uint32_t), 5000u);
    if (ok != 0) {
        __atomic_add_fetch(&g_wokenCount, 1u, __ATOMIC_RELEASE);
    }
    return ok ? 0u : 1u;
}

} // namespace

extern "C" void mainCRTStartup() {
    const char* cmdLine = GetCommandLineA();
    if (containsSub(cmdLine, "--lowbox-child")) {
        ExitProcess(runLowBoxChild());
    }
    if (containsSub(cmdLine, "--alpc-zc-child")) {
        ExitProcess(runAlpcZeroCopyChild());
    }

    printStr("=== [M140 PILLAR 6 OBJECT MANAGER, SYNC, IPC & SRM TRUE 100% LIVE HOT-PATH] ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Unified Kernel Object Namespace (\RPC Control, \KnownDlls, \??)
    // ------------------------------------------------------------------------
    {
        bool rootOk = false, kdOk = false, qqOk = false, rpcLiveOk = false, rpcCleanOk = false;
        uint32_t kdFound = 0u;

        void* hRoot = OpenDirectoryObjectMica("\\", micant::abi::MICA_DIRECTORY_QUERY);
        if (hRoot) {
            micant::abi::MicaDirectoryQueryResp q{};
            if (QueryDirectoryObjectMica(hRoot, &q) != 0) {
                bool hasRpc = false, hasKd = false, hasQq = false;
                for (uint32_t i = 0u; i < q.count; ++i) {
                    if (eqICase(q.entries[i].name, "RPC Control")) hasRpc = true;
                    if (eqICase(q.entries[i].name, "KnownDlls"))   hasKd  = true;
                    if (eqICase(q.entries[i].name, "??"))          hasQq  = true;
                }
                rootOk = (hasRpc && hasKd && hasQq);
            }
            CloseHandle(hRoot);
        }

        void* hKd = OpenDirectoryObjectMica("\\KnownDlls", micant::abi::MICA_DIRECTORY_QUERY);
        if (hKd) {
            micant::abi::MicaDirectoryQueryResp q{};
            if (QueryDirectoryObjectMica(hKd, &q) != 0) {
                for (uint32_t i = 0u; i < q.count; ++i) {
                    if (eqICase(q.entries[i].name, "ntdll.dll") ||
                        eqICase(q.entries[i].name, "kernel32.dll") ||
                        eqICase(q.entries[i].name, "user32.dll") ||
                        eqICase(q.entries[i].name, "gdi32.dll") ||
                        eqICase(q.entries[i].name, "advapi32.dll")) {
                        kdFound++;
                    }
                }
                kdOk = (kdFound >= 5u);
            }
            CloseHandle(hKd);
        }

        void* hQq = OpenSymbolicLinkObjectMica("\\??", micant::abi::MICA_SYMBOLIC_LINK_QUERY);
        if (hQq) {
            char target[64]{};
            if (QuerySymbolicLinkObjectMica(hQq, target, sizeof(target)) != 0) {
                qqOk = eqICase(target, "\\DosDevices");
            }
            CloseHandle(hQq);
        }

        // Create a real live ALPC connection port -> MUST appear dynamically inside \RPC Control!
        micant::abi::MicaAlpcCreatePortReq pReq{};
        copyStr(pReq.portName, sizeof(pReq.portName), "\\RPC Control\\M140_NsProbe");
        if (AlpcCreatePortMica(&pReq) != 0 && pReq.outPortHandle != 0ULL) {
            void* hRpc = OpenDirectoryObjectMica("\\RPC Control", micant::abi::MICA_DIRECTORY_QUERY);
            if (hRpc) {
                micant::abi::MicaDirectoryQueryResp q{};
                if (QueryDirectoryObjectMica(hRpc, &q) != 0) {
                    for (uint32_t i = 0u; i < q.count; ++i) {
                        if (eqICase(q.entries[i].name, "M140_NsProbe") &&
                            eqICase(q.entries[i].typeName, "ALPC Port")) {
                            rpcLiveOk = true;
                        }
                    }
                }
                CloseHandle(hRpc);
            }
            CloseHandle(reinterpret_cast<void*>(pReq.outPortHandle));

            // Re-query after close -> MUST disappear cleanly!
            void* hRpc2 = OpenDirectoryObjectMica("\\RPC Control", micant::abi::MICA_DIRECTORY_QUERY);
            if (hRpc2) {
                micant::abi::MicaDirectoryQueryResp q2{};
                if (QueryDirectoryObjectMica(hRpc2, &q2) != 0) {
                    bool stillThere = false;
                    for (uint32_t i = 0u; i < q2.count; ++i) {
                        if (eqICase(q2.entries[i].name, "M140_NsProbe")) stillThere = true;
                    }
                    rpcCleanOk = !stillThere;
                }
                CloseHandle(hRpc2);
            }
        }

        bool t1 = rootOk && kdOk && qqOk && rpcLiveOk && rpcCleanOk;
        printStr(t1 ? "  [PASS] Test 1: Unified Ob Namespace (Root=" : "  [FAIL] Test 1: Unified Ob Namespace (Root=");
        printDec(rootOk ? 1u : 0u); printStr(" KnownDlls="); printDec(kdFound);
        printStr(" DosLink="); printDec(qqOk ? 1u : 0u);
        printStr(" RpcCtrlLive="); printDec(rpcLiveOk ? 1u : 0u); printStr(")\r\n");
        if (t1) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 2: Live SRM LowBox / AppContainer Child-Process Enforcement
    // ------------------------------------------------------------------------
    {
        // Create High-IL secret file + High-IL event + Package-allowed event
        void* hSecFile = CreateFileW(L"C:\\m140_high_secret.txt", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW,
                                     nullptr, CREATE_ALWAYS, FILE_ATTR_NORMAL, nullptr);
        if (validHandle(hSecFile)) {
            const char secret[] = "TOP_SECRET_HIGH_IL_M140";
            uint32_t wr = 0u;
            WriteFile(hSecFile, secret, 23u, &wr, nullptr);
            CloseHandle(hSecFile);
        }
        void* hHighEv = CreateEventW(nullptr, 1, 0, L"Global\\M140_HighIL_Event");
        void* hPkgEv  = CreateEventW(nullptr, 1, 0, L"Global\\M140_Pkg_Allow_Event");

        void* hSelfTok = nullptr;
        bool openTokOk = (OpenProcessToken(GetCurrentProcess(), micant::abi::MICA_TOKEN_ALL_ACCESS, &hSelfTok) != 0) &&
                         (hSelfTok != nullptr);

        micant::abi::MicaCreateLowBoxToken140Req lbReq{};
        lbReq.baseTokenHandle = reinterpret_cast<uint64_t>(hSelfTok);
        lbReq.packageSidHash  = kTestPkgHash;
        lbReq.capabilityMask  = kTestCapMask;
        bool lbTokOk = openTokOk &&
                       (CreateLowBoxToken140Mica(&lbReq, sizeof(lbReq)) != 0) &&
                       (lbReq.outLowBoxTokenHandle != 0ULL) &&
                       (lbReq.outIsLowBox == 1u) &&
                       (lbReq.outIntegrityRid == micant::abi::MICA_SECURITY_MANDATORY_LOW_RID);

        uint32_t childExit = 0xFFu;
        bool spawnedOk = false;
        if (lbTokOk) {
            wchar_t cmdBuf[] = L"win32_ob_hotpath140_test.exe --lowbox-child";
            ProcessInformation pi{};
            if (CreateProcessAsUserW(
                    reinterpret_cast<void*>(lbReq.outLowBoxTokenHandle),
                    L"C:\\Windows\\System32\\win32_ob_hotpath140_test.exe",
                    cmdBuf, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi) != 0) {
                spawnedOk = true;
                (void)WaitForSingleObject(pi.hProcess, INFINITE_MS);
                (void)GetExitCodeProcess(pi.hProcess, &childExit);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }

        // Confirm LowBox child signaled its authorized event AND wrote its package file!
        bool pkgEvSig = (hPkgEv != nullptr) && (WaitForSingleObject(hPkgEv, 0u) == 0u);
        bool pkgFileOk = false;
        void* hPkgRd = CreateFileW(L"C:\\m140_pkg_ok.txt", GENERIC_READ, FILE_SHARE_RW,
                                   nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
        if (validHandle(hPkgRd)) {
            char buf[32]{};
            uint32_t rd = 0u;
            if (ReadFile(hPkgRd, buf, sizeof(buf) - 1, &rd, nullptr) != 0 && rd == 18u &&
                containsSub(buf, "M140_LOWBOX_PKG_OK")) {
                pkgFileOk = true;
            }
            CloseHandle(hPkgRd);
        }

        if (lbReq.outLowBoxTokenHandle != 0ULL) CloseHandle(reinterpret_cast<void*>(lbReq.outLowBoxTokenHandle));
        if (hSelfTok) CloseHandle(hSelfTok);
        if (hHighEv)  CloseHandle(hHighEv);
        if (hPkgEv)   CloseHandle(hPkgEv);
        (void)DeleteFileW(L"C:\\m140_high_secret.txt");
        (void)DeleteFileW(L"C:\\m140_pkg_ok.txt");

        micant::abi::MicaObHotPath140Telemetry t2Tel{};
        (void)QueryObHotPath140Mica(&t2Tel, sizeof(t2Tel));

        bool t2 = lbTokOk && spawnedOk && (childExit == 0u) && pkgEvSig && pkgFileOk &&
                  (t2Tel.lowBoxFileDenials >= 1ULL) && (t2Tel.lowBoxObDenials >= 1ULL);
        printStr(t2 ? "  [PASS] Test 2: Live SRM LowBox Child Enforcement (Exit=" : "  [FAIL] Test 2: Live SRM LowBox Child Enforcement (Exit=");
        printDec(childExit); printStr(" FileDeny="); printDec(t2Tel.lowBoxFileDenials);
        printStr(" ObDeny="); printDec(t2Tel.lowBoxObDenials);
        printStr(" PkgOk="); printDec((pkgEvSig && pkgFileOk) ? 1u : 0u); printStr(")\r\n");
        if (t2) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 3: True 2-Process Cross-CR3 Zero-Copy ALPC Physical Section Sharing
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaAlpcCreatePortReq pReq{};
        copyStr(pReq.portName, sizeof(pReq.portName), "\\RPC Control\\M140_ZeroCopyPort");
        bool portOk = (AlpcCreatePortMica(&pReq) != 0) && (pReq.outPortHandle != 0ULL);
        uint64_t hConn = pReq.outPortHandle;

        ProcessInformation pi{};
        bool childSpawned = false;
        if (portOk) {
            wchar_t cmdBuf[] = L"win32_ob_hotpath140_test.exe --alpc-zc-child";
            childSpawned = (CreateProcessW(
                L"C:\\Windows\\System32\\win32_ob_hotpath140_test.exe",
                cmdBuf, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi) != 0);
        }

        bool zcVerifyOk = false;
        uint64_t parentPhys = 0ULL, childPhys = 0ULL, parentCr3 = 0ULL, childCr3 = 0ULL;
        uint32_t childExit = 0xFFu;

        if (portOk && childSpawned) {
            // Receive LPC_CONNECTION_REQUEST
            micant::abi::MicaAlpcMessagePacket connPkt{};
            micant::abi::MicaAlpcSendWaitRecvReq rxConn{};
            rxConn.portHandle   = hConn;
            rxConn.recvPacketVa = reinterpret_cast<uint64_t>(&connPkt);
            bool gotConn = (AlpcSendWaitReceivePortMica(&rxConn) != 0) &&
                           (connPkt.header.type == micant::abi::MICA_LPC_CONNECTION_REQUEST);

            uint64_t hSrvComm = 0ULL;
            if (gotConn) {
                micant::abi::MicaAlpcAcceptPortReq accReq{};
                accReq.connectionPortHandle = hConn;
                accReq.messageId            = connPkt.header.messageId;
                accReq.acceptConnection     = 1u;
                accReq.portContext          = 0x140ULL;
                if (AlpcAcceptConnectPortMica(&accReq) != 0) hSrvComm = accReq.outServerCommHandle;
            }

            if (hSrvComm != 0ULL) {
                // Create 4 KiB ALPC Port Section + Map in Parent CR3
                micant::abi::MicaAlpcPortSection140Req secReq{};
                secReq.portHandle  = hSrvComm;
                secReq.sectionSize = 4096u;
                bool secOk = (AlpcCreatePortSection140Mica(&secReq, sizeof(secReq)) != 0) &&
                             (secReq.sectionHandle != 0ULL) && (secReq.outPhysAddr0 != 0ULL);

                micant::abi::MicaAlpcPortSection140Req viewReq{};
                viewReq.portHandle    = hSrvComm;
                viewReq.sectionHandle = secReq.sectionHandle;
                bool pViewOk = secOk &&
                               (AlpcCreateSectionView140Mica(&viewReq, sizeof(viewReq)) != 0) &&
                               (viewReq.viewBaseVa != 0ULL);

                if (pViewOk) {
                    parentPhys = viewReq.outPhysAddr0;
                    parentCr3  = viewReq.outCr3Phys;
                    auto* pWords = reinterpret_cast<volatile uint32_t*>(viewReq.viewBaseVa);
                    for (uint32_t i = 0u; i < 512u; ++i) pWords[i] = (0x140A0000u ^ i);

                    // Wait for Child's "GET_SEC" request on Connection Port
                    micant::abi::MicaAlpcMessagePacket req1{};
                    micant::abi::MicaAlpcSendWaitRecvReq swr1{};
                    swr1.portHandle   = hConn;
                    swr1.recvPacketVa = reinterpret_cast<uint64_t>(&req1);
                    if (AlpcSendWaitReceivePortMica(&swr1) != 0) {
                        AlpcSecOfferPayload offer{ secReq.sectionHandle, parentPhys, parentCr3 };
                        micant::abi::MicaAlpcMessagePacket rep1{};
                        rep1.header.type       = micant::abi::MICA_LPC_REPLY;
                        rep1.header.messageId  = req1.header.messageId;
                        rep1.header.dataLength = sizeof(offer);
                        memcpy(rep1.data, &offer, sizeof(offer));

                        micant::abi::MicaAlpcSendWaitRecvReq txRep1{};
                        txRep1.portHandle   = hSrvComm;
                        txRep1.sendPacketVa = reinterpret_cast<uint64_t>(&rep1);
                        (void)AlpcSendWaitReceivePortMica(&txRep1);

                        // Wait for Child's "CHILD_DONE" proof after Child mutated upper 2 KiB in Child's CR3!
                        micant::abi::MicaAlpcMessagePacket req2{};
                        micant::abi::MicaAlpcSendWaitRecvReq swr2{};
                        swr2.portHandle   = hConn;
                        swr2.recvPacketVa = reinterpret_cast<uint64_t>(&req2);
                        if (AlpcSendWaitReceivePortMica(&swr2) != 0 && req2.header.dataLength >= sizeof(AlpcSecDonePayload)) {
                            AlpcSecDonePayload done{};
                            memcpy(&done, req2.data, sizeof(done));
                            childPhys = done.childPhys0;
                            childCr3  = done.childCr3;

                            // ZERO-COPY PROOF: Parent reads Child's mutation straight out of Parent's VA!
                            bool upperMatch = true;
                            for (uint32_t i = 0u; i < 512u; ++i) {
                                if (pWords[512u + i] != (0x140B0000u ^ i)) { upperMatch = false; break; }
                            }
                            zcVerifyOk = (done.readPatternOk == 1u) && upperMatch &&
                                         (parentPhys == childPhys) && (parentPhys != 0ULL) &&
                                         (parentCr3 != childCr3) && (childCr3 != 0ULL);

                            // Send ACK so Child exits cleanly
                            micant::abi::MicaAlpcMessagePacket ack{};
                            ack.header.type       = micant::abi::MICA_LPC_REPLY;
                            ack.header.messageId  = req2.header.messageId;
                            ack.header.dataLength = 3u;
                            copyStr(reinterpret_cast<char*>(ack.data), sizeof(ack.data), "OK");
                            micant::abi::MicaAlpcSendWaitRecvReq txAck{};
                            txAck.portHandle   = hSrvComm;
                            txAck.sendPacketVa = reinterpret_cast<uint64_t>(&ack);
                            (void)AlpcSendWaitReceivePortMica(&txAck);
                        }
                    }

                    // Unmap Parent view AND close section handle (0 PFN leaks!)
                    micant::abi::MicaAlpcPortSection140Req delReq{};
                    delReq.viewBaseVa = viewReq.viewBaseVa;
                    delReq.flags      = micant::abi::MICA_ALPC_SECVIEW_CLOSE_SECTION;
                    (void)AlpcDeleteSectionView140Mica(&delReq, sizeof(delReq));
                }
                CloseHandle(reinterpret_cast<void*>(hSrvComm));
            }
            (void)WaitForSingleObject(pi.hProcess, INFINITE_MS);
            (void)GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (hConn != 0ULL) CloseHandle(reinterpret_cast<void*>(hConn));

        micant::abi::MicaObHotPath140Telemetry t3Tel{};
        (void)QueryObHotPath140Mica(&t3Tel, sizeof(t3Tel));
        bool t3 = zcVerifyOk && (childExit == 0u) &&
                  (t3Tel.alpcSectionCrossCr3Maps >= 1ULL) &&
                  (t3Tel.alpcSectionViewsActive == 0ULL) &&
                  (t3Tel.alpcSectionsActive == 0ULL);

        printStr(t3 ? "  [PASS] Test 3: 2-Process Cross-CR3 Zero-Copy ALPC Section (PA=" : "  [FAIL] Test 3: 2-Process Cross-CR3 Zero-Copy ALPC Section (PA=");
        printHex64(parentPhys); printStr(" CrossCR3="); printDec(t3Tel.alpcSectionCrossCr3Maps);
        printStr(" Active="); printDec(t3Tel.alpcSectionsActive); printStr("/"); printDec(t3Tel.alpcSectionViewsActive);
        printStr(" ChildExit="); printDec(childExit); printStr(")\r\n");
        if (t3) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 4: Live Multi-Core Blocking WaitOnAddress + WakeByAddressSingle/All
    // ------------------------------------------------------------------------
    {
        __atomic_store_n(&g_futexWord, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_parkedReady, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_wokenCount, 0u, __ATOMIC_RELEASE);

        void* hWorkers[3]{};
        bool createdAll = true;
        for (uint32_t i = 0u; i < 3u; ++i) {
            uint32_t tid = 0u;
            hWorkers[i] = CreateThread(nullptr, 0u, FutexApWorker, reinterpret_cast<void*>(static_cast<uintptr_t>(i + 1u)), 0u, &tid);
            if (!hWorkers[i]) createdAll = false;
        }

        // Wait until all 3 AP workers reached the park barrier, then let them enter NtWaitOnAddress
        for (uint32_t spin = 0u; spin < 200u && __atomic_load_n(&g_parkedReady, __ATOMIC_ACQUIRE) < 3u; ++spin) {
            Sleep(2u);
        }
        Sleep(25u);

        uint32_t beforeWake = __atomic_load_n(&g_wokenCount, __ATOMIC_ACQUIRE);

        // Mutate futex word & wake STRICTLY 1 parked AP worker via WakeByAddressSingle!
        __atomic_store_n(&g_futexWord, 1u, __ATOMIC_RELEASE);
        WakeByAddressSingle(const_cast<uint32_t*>(&g_futexWord));
        Sleep(25u);
        uint32_t afterSingle = __atomic_load_n(&g_wokenCount, __ATOMIC_ACQUIRE);

        // Wake the remaining 2 parked AP workers simultaneously via WakeByAddressAll!
        WakeByAddressAll(const_cast<uint32_t*>(&g_futexWord));
        for (uint32_t i = 0u; i < 3u; ++i) {
            if (hWorkers[i]) {
                (void)WaitForSingleObject(hWorkers[i], 5000u);
                CloseHandle(hWorkers[i]);
            }
        }
        uint32_t afterAll = __atomic_load_n(&g_wokenCount, __ATOMIC_ACQUIRE);

        micant::abi::MicaObHotPath140Telemetry t4Tel{};
        (void)QueryObHotPath140Mica(&t4Tel, sizeof(t4Tel));

        bool t4 = createdAll && (beforeWake == 0u) && (afterSingle == 1u) && (afterAll == 3u) &&
                  (t4Tel.addrWaitWakeSingles >= 1ULL) && (t4Tel.addrWaitWakeAlls >= 1ULL);
        printStr(t4 ? "  [PASS] Test 4: Live Multi-Core WaitOnAddress Single/All (Before=" : "  [FAIL] Test 4: Live Multi-Core WaitOnAddress Single/All (Before=");
        printDec(beforeWake); printStr(" Single="); printDec(afterSingle);
        printStr(" All="); printDec(afterAll); printStr(")\r\n");
        if (t4) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 5: LowBox Token Zero-Leak & Unified Namespace Telemetry
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaObHotPath140Telemetry tel{};
        bool ok = (QueryObHotPath140Mica(&tel, sizeof(tel)) != 0) &&
                  (tel.magic == micant::abi::MICA_M140_OBHP_MAGIC) &&
                  (tel.unifiedNamespaceReady == 1u) &&
                  (tel.knownDllEntries >= 5u) &&
                  (tel.callerIsLowBox == 0u) &&
                  (tel.callerIntegrityRid == micant::abi::MICA_SECURITY_MANDATORY_SYSTEM_RID) &&
                  (tel.lowBoxTokensCreated >= 1ULL) &&
                  (tel.lowBoxFileDenials >= 1ULL) &&
                  (tel.lowBoxObDenials >= 1ULL);

        printStr(ok ? "  [PASS] Test 5: LowBox Token Zero-Leak & Namespace Telemetry (NS=" : "  [FAIL] Test 5: LowBox Token Zero-Leak & Namespace Telemetry (NS=");
        printDec(tel.unifiedNamespaceReady); printStr(" KD="); printDec(tel.knownDllEntries);
        printStr(" LBToks="); printDec(tel.lowBoxTokensCreated); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 6: 752-Export Unique WDK Ob/SRM Audit via \Device\MicaDiag (748 IAT!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM140WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        copyStr(req.deviceName, sizeof(req.deviceName), "\\Device\\MicaDiag");
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M140_OBHP_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        bool ioctlOk = (DeviceIoControlMica(&req) != 0) &&
                       (rep.magic == micant::abi::MICA_M140_OBHP_MAGIC) &&
                       (rep.obAuditAndTempOk == 1u) &&
                       (rep.obSetSdOk == 1u) &&
                       (rep.seAccessCheckExOk == 1u) &&
                       (rep.seAuditHardLinkOk == 1u) &&
                       (rep.seClientSecurityExOk == 1u) &&
                       (rep.seQuerySetSdOk == 1u) &&
                       (rep.wdkCallCount == 8u) &&
                       (rep.wdkExportCount == 752u);

        printStr(ioctlOk ? "  [PASS] Test 6: 752-WDK Ob/SRM Audit (748 IAT! AudTmp=" : "  [FAIL] Test 6: 752-WDK Ob/SRM Audit (748 IAT! AudTmp=");
        printDec(rep.obAuditAndTempOk); printStr(" ObSD="); printDec(rep.obSetSdOk);
        printStr(" SeAccEx="); printDec(rep.seAccessCheckExOk); printStr(" SeSD="); printDec(rep.seQuerySetSdOk);
        printStr(")\r\n");
        if (ioctlOk) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 7: Cross-CR3 Zero-Leak & \RPC Control Namespace Hygiene
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaObHotPath140Telemetry tel{};
        bool telOk = (QueryObHotPath140Mica(&tel, sizeof(tel)) != 0) &&
                     (tel.alpcSectionsActive == 0ULL) &&
                     (tel.alpcSectionViewsActive == 0ULL) &&
                     (tel.activeRpcControlPorts == 0u);
        printStr(telOk ? "  [PASS] Test 7: Cross-CR3 Zero-Leak & \\RPC Control Hygiene (SecAct=" : "  [FAIL] Test 7: Cross-CR3 Zero-Leak & \\RPC Control Hygiene (SecAct=");
        printDec(tel.alpcSectionsActive); printStr(" ViewAct="); printDec(tel.alpcSectionViewsActive);
        printStr(" RpcPorts="); printDec(tel.activeRpcControlPorts); printStr(")\r\n");
        if (telOk) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 8: 4-Core AP Concurrency & WDK 752 Seal
    // ------------------------------------------------------------------------
    {
        void* hTh = GetCurrentThread();
        uint32_t okCores = 0u;
        micant::abi::MicaObHotPath140Telemetry finalTel{};
        for (uint32_t c = 0u; c < 4u; ++c) {
            (void)SetThreadAffinityMask(hTh, 1ULL << c);
            Sleep(1u);
            micant::abi::MicaObHotPath140Telemetry t{};
            if (QueryObHotPath140Mica(&t, sizeof(t)) != 0 &&
                t.magic == micant::abi::MICA_M140_OBHP_MAGIC &&
                t.unifiedNamespaceReady == 1u &&
                t.knownDllEntries >= 5u &&
                t.alpcSectionCrossCr3Maps >= 1ULL &&
                t.alpcSectionsActive == 0ULL &&
                t.alpcSectionViewsActive == 0ULL &&
                t.wdk752Calls >= 8u &&
                t.wdkExportCount == 752u) {
                okCores++;
                finalTel = t;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFULL);

        bool t8 = (okCores == 4u) && (finalTel.apQueryCalls >= 3u);
        printStr(t8 ? "  [PASS] Test 8: 4-Core AP Concurrency & WDK 752 Seal (" : "  [FAIL] Test 8: 4-Core AP Concurrency & WDK 752 Seal (");
        printDec(okCores); printStr("/4 | WDK752="); printDec(finalTel.wdk752Calls);
        printStr(" ApCalls="); printDec(finalTel.apQueryCalls);
        printStr(" CrossCR3="); printDec(finalTel.alpcSectionCrossCr3Maps); printStr(")\r\n");
        if (t8) passed++;
    }

    printStr("M140 Pillar 6 Object Manager, Sync, IPC & SRM True 100% Live Hot-Path Summary: ");
    printDec(passed);
    printStr("/8 PASSED\r\n");
    flushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}
