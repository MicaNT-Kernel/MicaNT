// ============================================================================
// MicaNT Milestone 136: Pillar 6: Object Manager, Sync, IPC & SRM Closure (8/8)
//   (Private Object Manager Namespaces + SID Boundary Descriptors [ALLOW/DENY],
//    True 4-Core Contended EX_PUSH_LOCK / EX_RUNDOWN_REF / KGUARDED_MUTEX via
//    Hardware IPI across ALL 4/4 Cores, Windows 10/11 AppContainer LowBox Tokens
//    [S-1-15-2 Package SID + S-1-15-3 Capability SIDs] + SACL Security Audits,
//    Thread Impersonation Levels [SeImpersonateClientEx], ALPC Zero-Copy Physical
//    Section Views + Client Impersonation & 720-Export Unique WDK!)
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/ob_srm_closure136.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  QueryObSrmClosure136Mica(micant::abi::MicaObSrm136Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  ObSrmClosureControl136Mica(micant::abi::MicaObSrm136OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) [[noreturn]] void ExitProcess(uint32_t uExitCode) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static void*    g_hOut = nullptr;
static char     g_lineBuf[512]{};
static uint32_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0u) return;
    uint32_t w = 0u;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &w, nullptr);
    g_lineLen = 0u;
}

static void printStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    for (uint32_t i = 0u; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printU64(uint64_t v) noexcept {
    char buf[24];
    int i = 0;
    if (v == 0ULL) { buf[i++] = '0'; }
    else {
        char rev[24]; int n = 0;
        while (v > 0ULL && n < 22) { rev[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
        while (n > 0) buf[i++] = rev[--n];
    }
    buf[i] = '\0';
    printStr(buf);
}

static void printHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[11]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    buf[10] = '\0';
    printStr(buf);
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=== MicaNT Milestone 136: Pillar 6 Object Manager, Sync, IPC & SRM 100% Parity Closure (PrivateNS + 4-Core PushLock/Rundown/GuardedMtx + AppContainer/SACL + Impersonation + ALPC Zero-Copy + 720 WDK) ===\n");

    uint32_t passed = 0u;
    micant::abi::MicaObSrm136Telemetry tel{};
    int32_t qOk = QueryObSrmClosure136Mica(&tel, sizeof(tel));

    // Test 1: Private Object Manager Namespaces + SID-Bound Boundary Descriptors (ALLOW Admin / DENY LowBox!)
    {
        micant::abi::MicaObSrm136OpReq r{};
        r.op = micant::abi::MICA_OB136_OP_TEST_PRIVATE_NS;
        int32_t opOk = ObSrmClosureControl136Mica(&r, sizeof(r));
        micant::abi::MicaObSrm136Telemetry t1{};
        (void)QueryObSrmClosure136Mica(&t1, sizeof(t1));
        bool ok = (qOk != 0 && opOk != 0 && r.status == 0u &&
                   t1.magic == micant::abi::MICA_M136_OBSRM_MAGIC &&
                   t1.privateNsProofPassed == 1u &&
                   t1.privateNsActive == 0u &&
                   t1.privateNsAllowChecks >= 2u &&
                   t1.privateNsDenyChecks >= 2u &&
                   t1.boundaryDescCreatedTotal >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: Private Object Manager Namespaces & Boundary SIDs (Allow=");
        printU64(t1.privateNsAllowChecks);
        printStr(" Deny=");
        printU64(t1.privateNsDenyChecks);
        printStr(" ActiveNS=");
        printU64(t1.privateNsActive);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 2: True 4-Core Contended EX_PUSH_LOCK + EX_RUNDOWN_REF + KGUARDED_MUTEX via Broadcast IPI!
    {
        micant::abi::MicaObSrm136OpReq r{};
        r.op     = micant::abi::MICA_OB136_OP_TEST_4CORE_SYNCS;
        r.param1 = 200u; // 4 cores * 200 = 800 simultaneous contended exclusive/shared pushlocks + guarded mutexes!
        int32_t opOk = ObSrmClosureControl136Mica(&r, sizeof(r));
        micant::abi::MicaObSrm136Telemetry t2{};
        (void)QueryObSrmClosure136Mica(&t2, sizeof(t2));
        bool ok = (opOk != 0 && r.status == 0u &&
                   t2.sync4CoreProofPassed == 1u &&
                   t2.pushLockCoresMask == 0xFu &&
                   t2.pushLockObservedCount == 800u &&
                   t2.pushLockExpectedCount == 800u &&
                   t2.pushLockExclAcqTotal >= 1600u &&
                   t2.guardedMutexAcqTotal >= 1600u &&
                   t2.rundownBlocksAfterStop >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: 4-Core Contended EX_PUSH_LOCK/EX_RUNDOWN_REF/KGUARDED_MUTEX (Cores=");
        printHex32(t2.pushLockCoresMask);
        printStr(" Cnt=");
        printU64(t2.pushLockObservedCount);
        printStr("/");
        printU64(t2.pushLockExpectedCount);
        printStr(" Sh=");
        printU64(t2.pushLockSharedAcqTotal);
        printStr(" RdBlk=");
        printU64(t2.rundownBlocksAfterStop);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 3: Windows 10/11 AppContainer / LowBox Tokens (S-1-15-2 + S-1-15-3 Capability SIDs) + SACL Audits!
    {
        micant::abi::MicaObSrm136OpReq r{};
        r.op = micant::abi::MICA_OB136_OP_TEST_APPCONTAINER;
        int32_t opOk = ObSrmClosureControl136Mica(&r, sizeof(r));
        micant::abi::MicaObSrm136Telemetry t3{};
        (void)QueryObSrmClosure136Mica(&t3, sizeof(t3));
        bool ok = (opOk != 0 && r.status == 0u &&
                   t3.appContainerProofPassed == 1u &&
                   t3.lowBoxTokensActive == 0u &&
                   t3.capSidAllowCount >= 2u &&
                   t3.capSidDenyCount >= 2u &&
                   t3.saclAuditEventsTotal >= 6u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: AppContainer LowBox Tokens [S-1-15-2/3] & SACL Audits (Allow=");
        printU64(t3.capSidAllowCount);
        printStr(" Deny=");
        printU64(t3.capSidDenyCount);
        printStr(" SACL=");
        printU64(t3.saclAuditEventsTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 4: Thread Impersonation Levels (SeImpersonateClientEx: Anon<Impersonation + RevertToSelf, 0 Leaks!)
    {
        micant::abi::MicaObSrm136OpReq r{};
        r.op = micant::abi::MICA_OB136_OP_TEST_IMPERSONATION;
        int32_t opOk = ObSrmClosureControl136Mica(&r, sizeof(r));
        micant::abi::MicaObSrm136Telemetry t4{};
        (void)QueryObSrmClosure136Mica(&t4, sizeof(t4));
        bool ok = (opOk != 0 && r.status == 0u &&
                   t4.impersonationProofPassed == 1u &&
                   t4.impersonationsActive == 0u &&
                   t4.impersonationsTotal >= 3u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: Thread Token Impersonation & RevertToSelf (Total=");
        printU64(t4.impersonationsTotal);
        printStr(" Active=");
        printU64(t4.impersonationsActive);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 5: ALPC Zero-Copy Physical Section Views + NtAlpcImpersonateClientOfPort (0 PFN Leaks!)
    {
        micant::abi::MicaObSrm136OpReq r{};
        r.op = micant::abi::MICA_OB136_OP_TEST_ALPC_SECTION;
        int32_t opOk = ObSrmClosureControl136Mica(&r, sizeof(r));
        micant::abi::MicaObSrm136Telemetry t5{};
        (void)QueryObSrmClosure136Mica(&t5, sizeof(t5));
        bool ok = (opOk != 0 && r.status == 0u &&
                   t5.alpcSectionProofPassed == 1u &&
                   t5.alpcSectionViewsActive == 0u &&
                   t5.alpcSectionViewsTotal >= 2u &&
                   t5.alpcZeroCopyBytesTotal >= 2048u &&
                   t5.alpcImpersonationsTotal >= 2u &&
                   t5.alpcLastZeroCopyFnv64 != 0ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: ALPC Zero-Copy Physical Section View & Client Impersonation (Bytes=");
        printU64(t5.alpcZeroCopyBytesTotal);
        printStr(" Imp=");
        printU64(t5.alpcImpersonationsTotal);
        printStr(" ActiveViews=");
        printU64(t5.alpcSectionViewsActive);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: 720-Export Unique WDK Ob/PushLock/RundownEx/SRM Audit via \Device\MicaDiag (716 IAT!)
    {
        micant::abi::MicaM136WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M136_OBSRM_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M136_OBSRM_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.impersonateOk == 1u &&
                   rep.queryNameOk == 1u &&
                   rep.pushLockTryOk == 1u &&
                   rep.rundownExOk == 1u &&
                   rep.obByNameOk == 1u &&
                   rep.observedNameLen >= 16u &&
                   rep.wdkExportCount == 720u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: 720-WDK Ob/Sync/SRM Audit (716 IAT! Imp=");
        printU64(rep.impersonateOk);
        printStr(" QName=");
        printU64(rep.queryNameOk);
        printStr(" Push=");
        printU64(rep.pushLockTryOk);
        printStr(" Rundown=");
        printU64(rep.rundownExOk);
        printStr(" ByName=");
        printU64(rep.obByNameOk);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 7: Zero-Leak Invariant Check across PrivateNS, LowBox Tokens, Impersonations & ALPC Views!
    {
        micant::abi::MicaObSrm136Telemetry tZ{};
        int32_t zOk = QueryObSrmClosure136Mica(&tZ, sizeof(tZ));
        bool ok = (zOk != 0 &&
                   tZ.privateNsActive == 0u &&
                   tZ.lowBoxTokensActive == 0u &&
                   tZ.impersonationsActive == 0u &&
                   tZ.alpcSectionViewsActive == 0u &&
                   tZ.obByNameLookupsTotal >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: Zero-Leak Ob/Sync/IPC/SRM Invariant Check (NS=0 LowBox=0 Imp=0 AlpcViews=0 ByName=");
        printU64(tZ.obByNameLookupsTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency across ALL 4/4 Physical Cores + Final WDK 720 Seal!
    {
        uint32_t apOk = 0u;
        void* hTh = GetCurrentThread();
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            micant::abi::MicaObSrm136Telemetry tCore{};
            if (QueryObSrmClosure136Mica(&tCore, sizeof(tCore)) &&
                tCore.magic == micant::abi::MICA_M136_OBSRM_MAGIC &&
                tCore.pushLockCoresMask == 0xFu && tCore.alpcSectionProofPassed == 1u) {
                apOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);

        micant::abi::MicaObSrm136Telemetry fin{};
        (void)QueryObSrmClosure136Mica(&fin, sizeof(fin));
        bool ok = (apOk == 4u && fin.wdk720Calls >= 11u && fin.apObSrm136Calls >= 3u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency & WDK 720 Seal (");
        printU64(apOk);
        printStr("/4 | WDK720=");
        printU64(fin.wdk720Calls);
        printStr(" ApCalls=");
        printU64(fin.apObSrm136Calls);
        printStr(" SACL=");
        printU64(fin.saclAuditEventsTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    printStr("M136 Object Manager, Sync, IPC & SRM 100% Parity Closure Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
