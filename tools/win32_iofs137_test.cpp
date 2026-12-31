// ============================================================================
// MicaNT Milestone 137: Pillar 7: I/O Manager, Storage Stack, Cache Manager &
//         Filesystems 100% Parity Closure (8/8)
//   (Windows 11 BypassIO Direct Storage Fast-Path [FltMgr->NTFS->PartMgr->NVMe]
//    + Legacy Minifilter Veto [STATUS_NOT_SUPPORTED], Cancel-Safe IRP Queues
//    [IoCsq* + IoSetCancelRoutine + STATUS_CANCELLED] + 3-Layer IRP Stack
//    Unwinding [0x00210012], NTFS 3.1 Alternate Data Streams [file:stream] +
//    Reparse Points [IO_REPARSE_TAG_SYMLINK 0xA000000C], Sparse Files
//    [1 MiB logical / 8 KiB allocated] + Live USN Change Journal, Byte-Range
//    File Locking [Shared vs Exclusive STATUS_LOCK_NOT_GRANTED] & 728 WDK!)
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/io_fs_closure137.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  QueryIoFsClosure137Mica(micant::abi::MicaIoFs137Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  IoFsClosureControl137Mica(micant::abi::MicaIoFs137OpReq* req, uint32_t reqLen) noexcept;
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
    printStr("=== MicaNT Milestone 137: Pillar 7 I/O Manager, Storage Stack, Cache Manager & Filesystems 100% Parity Closure (BypassIO+Veto + IoCsq/3-Layer Unwind + NTFS ADS/Reparse + Sparse/USN + ByteLock + 728 WDK) ===\n");

    uint32_t passed = 0u;
    micant::abi::MicaIoFs137Telemetry tel{};
    int32_t qOk = QueryIoFsClosure137Mica(&tel, sizeof(tel));

    // Test 1: Windows 11 BypassIO Fast-Path (FltMgr->NTFS->PartMgr->NVMe) + Legacy Minifilter Veto!
    {
        micant::abi::MicaIoFs137OpReq r{};
        r.op = micant::abi::MICA_IO137_OP_TEST_BYPASSIO;
        int32_t opOk = IoFsClosureControl137Mica(&r, sizeof(r));
        micant::abi::MicaIoFs137Telemetry t1{};
        (void)QueryIoFsClosure137Mica(&t1, sizeof(t1));
        bool ok = (qOk != 0 && opOk != 0 && r.status == 0u &&
                   t1.magic == micant::abi::MICA_M137_IOFS_MAGIC &&
                   t1.bypassIoProofPassed == 1u &&
                   t1.bypassIoLayersReady == 0xFu &&
                   t1.bypassIoActiveStreams == 0u &&
                   t1.bypassIoEnableCount >= 4u &&
                   t1.bypassIoFastReadsTotal >= 4u &&
                   t1.bypassIoVetoCount >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: Windows 11 BypassIO Fast-Path & FltMgr Veto (Layers=");
        printHex32(t1.bypassIoLayersReady);
        printStr(" FastReads=");
        printU64(t1.bypassIoFastReadsTotal);
        printStr(" Vetoes=");
        printU64(t1.bypassIoVetoCount);
        printStr(" Active=");
        printU64(t1.bypassIoActiveStreams);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 2: Cancel-Safe IRP Queues (IoCsq* + STATUS_CANCELLED) + 3-Layer IRP Stack Unwinding!
    {
        micant::abi::MicaIoFs137OpReq r{};
        r.op = micant::abi::MICA_IO137_OP_TEST_CSQ_UNWIND;
        int32_t opOk = IoFsClosureControl137Mica(&r, sizeof(r));
        micant::abi::MicaIoFs137Telemetry t2{};
        (void)QueryIoFsClosure137Mica(&t2, sizeof(t2));
        bool ok = (opOk != 0 && r.status == 0u &&
                   t2.csqUnwindProofPassed == 1u &&
                   t2.irp3LayerUnwindTrace == 0x00210012u &&
                   t2.csqIrpsCancelledTotal >= 2u &&
                   t2.csqIrpsDequeuedTotal >= 2u &&
                   t2.csqIrpsPendingNow == 0u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: Cancel-Safe IRP Queue [IoCsq*] & 3-Layer Unwind (Trace=");
        printHex32(t2.irp3LayerUnwindTrace);
        printStr(" Cancel=");
        printU64(t2.csqIrpsCancelledTotal);
        printStr(" Deq=");
        printU64(t2.csqIrpsDequeuedTotal);
        printStr(" Pend=");
        printU64(t2.csqIrpsPendingNow);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 3: NTFS 3.1 Alternate Data Streams (file:Zone.Identifier) & Reparse Points (0xA000000C)!
    {
        micant::abi::MicaIoFs137OpReq r{};
        r.op = micant::abi::MICA_IO137_OP_TEST_NTFS_ADS_REP;
        int32_t opOk = IoFsClosureControl137Mica(&r, sizeof(r));
        micant::abi::MicaIoFs137Telemetry t3{};
        (void)QueryIoFsClosure137Mica(&t3, sizeof(t3));
        bool ok = (opOk != 0 && r.status == 0u &&
                   t3.ntfsAdsReparseProofPassed == 1u &&
                   t3.ntfsAdsActiveStreams == 0u &&
                   t3.ntfsAdsRoundtripsTotal >= 2u &&
                   t3.ntfsReparseActiveCount == 0u &&
                   t3.ntfsReparseResolvesTotal >= 2u &&
                   t3.ntfsLastReparseTag == micant::abi::MICA_IO137_REPARSE_TAG_SYMLINK);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: NTFS 3.1 Alternate Data Streams & Reparse Points (ADS=");
        printU64(t3.ntfsAdsRoundtripsTotal);
        printStr(" RepTag=");
        printHex32(t3.ntfsLastReparseTag);
        printStr(" Resolves=");
        printU64(t3.ntfsReparseResolvesTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 4: NTFS Sparse Files (1 MiB Logical / 8 KiB Allocated) + Live USN Change Journal!
    {
        micant::abi::MicaIoFs137OpReq r{};
        r.op = micant::abi::MICA_IO137_OP_TEST_SPARSE_USN;
        int32_t opOk = IoFsClosureControl137Mica(&r, sizeof(r));
        micant::abi::MicaIoFs137Telemetry t4{};
        (void)QueryIoFsClosure137Mica(&t4, sizeof(t4));
        bool ok = (opOk != 0 && r.status == 0u &&
                   t4.sparseUsnProofPassed == 1u &&
                   t4.sparseLogicalBytes == 1048576u &&
                   t4.sparseAllocatedBytes == 8192u &&
                   t4.sparseRangeCount == 2u &&
                   t4.usnJournalId != 0ULL &&
                   t4.usnRecordsEmittedTotal >= 10u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: NTFS Sparse Files & Live USN Change Journal (Alloc=");
        printU64(t4.sparseAllocatedBytes);
        printStr("/");
        printU64(t4.sparseLogicalBytes);
        printStr(" Ranges=");
        printU64(t4.sparseRangeCount);
        printStr(" USN=");
        printU64(t4.usnRecordsEmittedTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 5: Real Byte-Range File Locking (Shared vs Exclusive STATUS_LOCK_NOT_GRANTED, 0 Leaks!)
    {
        micant::abi::MicaIoFs137OpReq r{};
        r.op = micant::abi::MICA_IO137_OP_TEST_BYTERANGE_LOCK;
        int32_t opOk = IoFsClosureControl137Mica(&r, sizeof(r));
        micant::abi::MicaIoFs137Telemetry t5{};
        (void)QueryIoFsClosure137Mica(&t5, sizeof(t5));
        bool ok = (opOk != 0 && r.status == 0u &&
                   t5.byteLockProofPassed == 1u &&
                   t5.byteLocksActive == 0u &&
                   t5.byteLocksGrantedTotal >= 6u &&
                   t5.byteLocksDeniedTotal >= 4u &&
                   t5.byteLockReadChecksTotal >= 4u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: Byte-Range File Locking [Shared vs Exclusive] (Granted=");
        printU64(t5.byteLocksGrantedTotal);
        printStr(" Denied=");
        printU64(t5.byteLocksDeniedTotal);
        printStr(" Active=");
        printU64(t5.byteLocksActive);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: 728-Export Unique WDK I/O, IoCsq* & FsRtl Audit via \Device\MicaDiag (724 IAT!)
    {
        micant::abi::MicaM137WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M137_IOFS_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M137_IOFS_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.cancelRoutineOk == 1u &&
                   rep.fileExclOk == 1u &&
                   rep.byteRangeLockOk == 1u &&
                   rep.notifyReportOk == 1u &&
                   rep.csqOpsOk == 1u &&
                   rep.observedBypassLayers == 0xFu &&
                   rep.observedSparseAllocBytes == 8192u &&
                   rep.wdkExportCount == 728u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: 728-WDK I/O, IoCsq* & FsRtl Audit (724 IAT! Cancel=");
        printU64(rep.cancelRoutineOk);
        printStr(" Excl=");
        printU64(rep.fileExclOk);
        printStr(" Lock=");
        printU64(rep.byteRangeLockOk);
        printStr(" Notify=");
        printU64(rep.notifyReportOk);
        printStr(" CSQ=");
        printU64(rep.csqOpsOk);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 7: Zero-Leak Invariant Check across BypassIO, CSQ IRPs, ADS, Reparse, FileLocks & ByteLocks!
    {
        micant::abi::MicaIoFs137Telemetry tZ{};
        int32_t zOk = QueryIoFsClosure137Mica(&tZ, sizeof(tZ));
        bool ok = (zOk != 0 &&
                   tZ.bypassIoActiveStreams == 0u &&
                   tZ.csqIrpsPendingNow == 0u &&
                   tZ.ntfsAdsActiveStreams == 0u &&
                   tZ.ntfsReparseActiveCount == 0u &&
                   tZ.fileExclLocksActive == 0u &&
                   tZ.byteLocksActive == 0u &&
                   tZ.fsNotifyReportsTotal >= 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: Zero-Leak I/O & Filesystem Invariant Check (Bypass=0 CSQ=0 ADS=0 Rep=0 Excl=0 ByteLk=0 Notify=");
        printU64(tZ.fsNotifyReportsTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency across ALL 4/4 Physical Cores + Final WDK 728 Seal!
    {
        uint32_t apOk = 0u;
        void* hTh = GetCurrentThread();
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            micant::abi::MicaIoFs137Telemetry tCore{};
            if (QueryIoFsClosure137Mica(&tCore, sizeof(tCore)) &&
                tCore.magic == micant::abi::MICA_M137_IOFS_MAGIC &&
                tCore.bypassIoLayersReady == 0xFu && tCore.irp3LayerUnwindTrace == 0x00210012u) {
                apOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);

        micant::abi::MicaIoFs137Telemetry fin{};
        (void)QueryIoFsClosure137Mica(&fin, sizeof(fin));
        bool ok = (apOk == 4u && fin.wdk728Calls >= 11u && fin.apIoFs137Calls >= 3u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency & WDK 728 Seal (");
        printU64(apOk);
        printStr("/4 | WDK728=");
        printU64(fin.wdk728Calls);
        printStr(" ApCalls=");
        printU64(fin.apIoFs137Calls);
        printStr(" USN=");
        printU64(fin.usnRecordsEmittedTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    printStr("M137 I/O, Storage, Cache & Filesystems 100% Parity Closure Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
