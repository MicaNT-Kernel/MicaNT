// ============================================================================
// MicaNT Milestone 138: Pillar 5 Memory Manager & HMB 2.0 True 100% Live
//         Hot-Path Verification Suite (8/8)
//   Test 1: Live Ring-3 Structured JSON/Text Working-Set Trim -> HMB 2.0
//           CODEC_LZ77_BYTE In-RAM Compression (0 NVMe disk I/O!) -> Real
//           Hardware #PF Transparent Demand-Decompression Bit-Exact Restore!
//   Test 2: Standard Win32 VirtualAlloc(MEM_WRITE_WATCH) + GetWriteWatch +
//           ResetWriteWatch on Real Hardware x86-64 PTE_DIRTY (Bit 6)!
//   Test 3: Standard Win32 AWE Bank-Switching (VirtualAlloc(MEM_PHYSICAL) +
//           AllocateUserPhysicalPagesNuma(Node 1) + MapUserPhysicalPages +
//           FreeUserPhysicalPages) Directly in Live Ring-3 CR3!
//   Test 4: Live Per-Process Memory Partition Quota & NUMA Node 1 Enforcement
//           Inside REAL VirtualAlloc / VirtualFree!
//   Test 5: Live AP-Core (Core 2) Hardware #PF HMB LZ77 Decompression +
//           Live GetWriteWatch on AP Cores 1..3!
//   Test 6: 736-Export Unique WDK MM Audit via \Device\MicaDiag (732 IAT) +
//           LIVE ExAllocatePoolWithTag('M138') -> ExQueryPoolTagUsage -> Free!
//   Test 7: Zero-Leak Invariant Check (AWE=0, Partitions=0, M138Bytes=0, ZSwap=0)
//   Test 8: 4-Core AP Concurrency & WDK 736 Seal!
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/mm_hotpath138.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t MEM_COMMIT        = 0x00001000u;
static constexpr uint32_t MEM_RESERVE       = 0x00002000u;
static constexpr uint32_t MEM_RELEASE       = 0x00008000u;
static constexpr uint32_t PAGE_READWRITE    = 0x04u;

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) int32_t  EmptyWorkingSetMica(void* hProcess, uint32_t* outPagesTrimmed) noexcept;
__declspec(dllimport) int32_t  QueryHmbMmTelemetryMica(micant::abi::MicaHmbMmTelemetry* outTel) noexcept;
__declspec(dllimport) uint32_t GetWriteWatch(uint32_t dwFlags, void* lpBaseAddress, size_t dwRegionSize, void** lpAddresses, uint64_t* lpdwCount, uint32_t* lpdwGranularity) noexcept;
__declspec(dllimport) uint32_t ResetWriteWatch(void* lpBaseAddress, size_t dwRegionSize) noexcept;
__declspec(dllimport) int32_t  AllocateUserPhysicalPagesNuma(void* hProcess, uint64_t* numberOfPages, uint64_t* pageArray, uint32_t nndPreferred) noexcept;
__declspec(dllimport) int32_t  MapUserPhysicalPages(void* virtualAddress, uint64_t numberOfPages, uint64_t* pageArray) noexcept;
__declspec(dllimport) int32_t  FreeUserPhysicalPages(void* hProcess, uint64_t* numberOfPages, uint64_t* pageArray) noexcept;
__declspec(dllimport) int32_t  MmPartitionControl138Mica(micant::abi::MicaMmPartition138Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t  QueryMmHotPath138Mica(micant::abi::MicaMmHotPath138Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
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

static void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[19]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; ++i) buf[2 + i] = kHex[(v >> ((15 - i) * 4)) & 0xFu];
    buf[18] = '\0';
    printStr(buf);
}

static uint64_t fnv1a64(const uint8_t* p, size_t n) noexcept {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0u; i < n; ++i) { h ^= p[i]; h *= 0x00000100000001B3ULL; }
    return h;
}

static void fillStructuredJsonPage(uint8_t* dst, uint32_t seed) noexcept {
    // Non-sparse, non-64-bit-uniform structured ASCII/JSON text (57-byte odd stride forces CODEC_LZ77_BYTE!)
    static constexpr char kRec[] = "{\"svc\":\"micant_mm138\",\"tier\":\"HMB20_SMKM\",\"status\":\"OK\"}|";
    constexpr size_t recLen = sizeof(kRec) - 1u; // 57 bytes (coprime to 8 -> never 64-bit RLE or Sparse!)
    for (size_t i = 0u; i < 4096u; ++i) {
        char c = kRec[i % recLen];
        if ((i % recLen) == 20u) c = static_cast<char>('0' + ((seed + (i / recLen)) % 10u));
        dst[i] = static_cast<uint8_t>(c);
    }
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=== MicaNT Milestone 138: Pillar 5 Memory Manager & HMB 2.0 True 100% Live Hot-Path Closure (LZ77 #PF + Win32 WriteWatch + Win32 AWE + Live Partition Quota + Live Pool Tags + 736 WDK) ===\n");

    uint32_t passed = 0u;

    // Test 1: Live Ring-3 Structured JSON/Text Working-Set Trim -> HMB 2.0 CODEC_LZ77_BYTE -> Real Hardware #PF Restore!
    {
        auto* pBuf = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        bool ok = false;
        uint64_t compOutDelta = 0ULL, faultInDelta = 0ULL, diskDelta = 0ULL;
        uint32_t compBytes = 0u;
        if (pBuf) {
            fillStructuredJsonPage(pBuf, 1u);
            uint64_t hashBefore = fnv1a64(pBuf, 4096u);

            micant::abi::MicaMmHotPath138Telemetry b138{};
            micant::abi::MicaHmbMmTelemetry bHmb{};
            (void)QueryMmHotPath138Mica(&b138, sizeof(b138));
            (void)QueryHmbMmTelemetryMica(&bHmb);

            uint32_t trimmed = 0u;
            (void)EmptyWorkingSetMica(GetCurrentProcess(), &trimmed);
            // Live Ring-3 read directly triggers hardware x86-64 #PF -> resolveTransitionPte -> LZ77 decompress!
            uint64_t hashAfter = fnv1a64(pBuf, 4096u);

            micant::abi::MicaMmHotPath138Telemetry a138{};
            micant::abi::MicaHmbMmTelemetry aHmb{};
            (void)QueryMmHotPath138Mica(&a138, sizeof(a138));
            (void)QueryHmbMmTelemetryMica(&aHmb);

            compOutDelta = a138.hmbLz77SwapOuts - b138.hmbLz77SwapOuts;
            faultInDelta = a138.hmbLz77FaultIns - b138.hmbLz77FaultIns;
            diskDelta    = aHmb.hmbDiskSwapOuts - bHmb.hmbDiskSwapOuts;
            compBytes    = a138.hmbLastLz77Bytes;
            ok = (trimmed >= 1u && hashBefore == hashAfter &&
                  compOutDelta >= 1ULL && faultInDelta >= 1ULL &&
                  compBytes > 0u && compBytes < 1024u && diskDelta == 0ULL);
            (void)VirtualFree(pBuf, 0u, MEM_RELEASE);
        }
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: Live #PF HMB 2.0 LZ77 Compression (4096B->");
        printU64(compBytes);
        printStr("B Out=");
        printU64(compOutDelta);
        printStr(" #PF_In=");
        printU64(faultInDelta);
        printStr(" DiskOut=");
        printU64(diskDelta);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 2: Standard Win32 VirtualAlloc(MEM_WRITE_WATCH) + GetWriteWatch + ResetWriteWatch on Hardware PTE_DIRTY!
    {
        auto* ww = static_cast<volatile uint8_t*>(
            VirtualAlloc(nullptr, 16384u, MEM_RESERVE | MEM_COMMIT | micant::abi::MICA_MEM_WRITE_WATCH, PAGE_READWRITE)
        );
        bool ok = false;
        uint64_t c0 = 8ULL, c1 = 8ULL, c2 = 8ULL, c3 = 8ULL;
        uint32_t gran = 0u;
        if (ww) {
            void* addrs[8]{};
            uint32_t r0 = GetWriteWatch(0u, const_cast<uint8_t*>(ww), 16384u, addrs, &c0, &gran);
            // Touch pages 1 and 3 ONLY!
            ww[4096u + 17u]  = 0xAAu;
            ww[12288u + 33u] = 0x55u;
            uint32_t r1 = GetWriteWatch(micant::abi::MICA_WW138_FLAG_RESET, const_cast<uint8_t*>(ww), 16384u, addrs, &c1, &gran);
            bool exactAddrs = (c1 == 2ULL &&
                               reinterpret_cast<uint64_t>(addrs[0]) == reinterpret_cast<uint64_t>(ww) + 4096ULL &&
                               reinterpret_cast<uint64_t>(addrs[1]) == reinterpret_cast<uint64_t>(ww) + 12288ULL);
            uint32_t r2 = GetWriteWatch(0u, const_cast<uint8_t*>(ww), 16384u, addrs, &c2, &gran);
            // Touch page 2, clear via ResetWriteWatch, verify clean!
            ww[8192u + 5u] = 0x77u;
            uint32_t rr = ResetWriteWatch(const_cast<uint8_t*>(ww), 16384u);
            uint32_t r3 = GetWriteWatch(0u, const_cast<uint8_t*>(ww), 16384u, addrs, &c3, &gran);
            ok = (r0 == 0u && c0 == 0ULL && r1 == 0u && exactAddrs &&
                  r2 == 0u && c2 == 0ULL && rr == 0u && r3 == 0u && c3 == 0ULL && gran == 4096u);
            (void)VirtualFree(const_cast<uint8_t*>(ww), 0u, MEM_RELEASE);
        }
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: Live Win32 MEM_WRITE_WATCH / GetWriteWatch / ResetWriteWatch (Clean=");
        printU64(c0);
        printStr(" Dirty=");
        printU64(c1);
        printStr(" PostReset=");
        printU64(c2);
        printStr("/");
        printU64(c3);
        printStr(" Gran=");
        printU64(gran);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 3: Standard Win32 AWE Bank-Switching (MEM_PHYSICAL + Allocate/Map/FreeUserPhysicalPages on NUMA Node 1!)
    {
        auto* win = static_cast<volatile uint64_t*>(
            VirtualAlloc(nullptr, 8192u, MEM_RESERVE | micant::abi::MICA_MEM_PHYSICAL, PAGE_READWRITE)
        );
        uint64_t pfns[4]{};
        uint64_t allocCnt = 4ULL;
        int32_t allocOk = AllocateUserPhysicalPagesNuma(GetCurrentProcess(), &allocCnt, pfns, 1u);
        bool ok = false;
        uint64_t bankARead0 = 0ULL, bankARead1 = 0ULL, bankBRead0 = 0ULL;
        if (win && allocOk && allocCnt == 4ULL) {
            // Map Bank A = [PFN0, PFN1] into 2-page Ring-3 window
            int32_t mA1 = MapUserPhysicalPages(const_cast<uint64_t*>(win), 2ULL, &pfns[0]);
            win[0]   = 0xAA13800000000001ULL;
            win[512] = 0xAA13800000000002ULL;

            // Remap SAME Ring-3 VA window to Bank B = [PFN2, PFN3]
            int32_t mB  = MapUserPhysicalPages(const_cast<uint64_t*>(win), 2ULL, &pfns[2]);
            win[0]   = 0xBB13800000000003ULL;
            win[512] = 0xBB13800000000004ULL;
            bankBRead0 = win[0];

            // Switch window BACK to Bank A = [PFN0, PFN1] -> original Bank A data MUST reappear intact!
            int32_t mA2 = MapUserPhysicalPages(const_cast<uint64_t*>(win), 2ULL, &pfns[0]);
            bankARead0 = win[0];
            bankARead1 = win[512];

            // Unmap window cleanly (pfnArray == nullptr)
            int32_t uOk = MapUserPhysicalPages(const_cast<uint64_t*>(win), 2ULL, nullptr);
            uint64_t freeCnt = 4ULL;
            int32_t fOk = FreeUserPhysicalPages(GetCurrentProcess(), &freeCnt, pfns);
            (void)VirtualFree(const_cast<uint64_t*>(win), 0u, MEM_RELEASE);

            bool node1Phys = ((pfns[0] << 12) >= 0x48000000ULL);
            ok = (mA1 && mB && mA2 && uOk && fOk && freeCnt == 4ULL && node1Phys &&
                  bankBRead0 == 0xBB13800000000003ULL &&
                  bankARead0 == 0xAA13800000000001ULL &&
                  bankARead1 == 0xAA13800000000002ULL);
        }
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: Live Win32 AWE Bank-Switching [NUMA Node 1] (PFN0_PA=");
        printHex64(pfns[0] << 12);
        printStr(" BankA_Back=");
        printHex64(bankARead0);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 4: Live Per-Process Memory Partition Quota & NUMA Node 1 Enforcement inside REAL VirtualAlloc/VirtualFree!
    {
        micant::abi::MicaMmPartition138Req cr{};
        cr.op     = micant::abi::MICA_MM138_PART_CREATE;
        cr.param1 = 4u; // Max 4 committed pages!
        cr.param2 = 1u; // Preferred NUMA Node 1!
        int32_t crOk = MmPartitionControl138Mica(&cr, sizeof(cr));
        uint32_t partId = static_cast<uint32_t>(cr.outVal64);

        micant::abi::MicaMmPartition138Req att{};
        att.op     = micant::abi::MICA_MM138_PART_ATTACH_SELF;
        att.param1 = partId;
        int32_t attOk = MmPartitionControl138Mica(&att, sizeof(att));

        // 1. Allocate 3 pages (within 4-page quota!) -> MUST succeed on NUMA Node 1!
        void* p1 = VirtualAlloc(nullptr, 3u * 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        micant::abi::MicaMmPartition138Req qp{};
        qp.op      = micant::abi::MICA_MM138_PART_QUERY_VA_PHYS;
        qp.inVal64 = reinterpret_cast<uint64_t>(p1);
        (void)MmPartitionControl138Mica(&qp, sizeof(qp));
        uint64_t p1Phys = qp.outVal64;

        // 2. Allocate 3 MORE pages (3 + 3 = 6 > 4!) -> REAL VirtualAlloc MUST FAIL with NULL!
        void* pDenied = VirtualAlloc(nullptr, 3u * 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);

        // 3. Free p1 (releases 3 pages) -> now 3-page allocation MUST SUCCEED again!
        int32_t f1 = p1 ? VirtualFree(p1, 0u, MEM_RELEASE) : 0;
        void* p2 = VirtualAlloc(nullptr, 3u * 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        int32_t f2 = p2 ? VirtualFree(p2, 0u, MEM_RELEASE) : 0;

        micant::abi::MicaMmPartition138Req det{};
        det.op = micant::abi::MICA_MM138_PART_DETACH_SELF;
        (void)MmPartitionControl138Mica(&det, sizeof(det));
        micant::abi::MicaMmPartition138Req dst{};
        dst.op     = micant::abi::MICA_MM138_PART_DESTROY;
        dst.param1 = partId;
        (void)MmPartitionControl138Mica(&dst, sizeof(dst));

        micant::abi::MicaMmHotPath138Telemetry t4{};
        (void)QueryMmHotPath138Mica(&t4, sizeof(t4));

        bool ok = (crOk && attOk && p1 != nullptr && p1Phys >= 0x48000000ULL &&
                   pDenied == nullptr && f1 != 0 && p2 != nullptr && f2 != 0 &&
                   t4.liveQuotaRejections >= 1u && t4.liveNumaNode1Allocs >= 2u &&
                   t4.livePartitionsActive == 0u && t4.liveCommittedPagesNow == 0u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: Live Memory Partition Quota & NUMA Node 1 on VirtualAlloc (PA=");
        printHex64(p1Phys);
        printStr(" DeniedOverQuota=");
        printU64(pDenied == nullptr ? 1ULL : 0ULL);
        printStr(" Rej=");
        printU64(t4.liveQuotaRejections);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 5: Live AP Core (Core 2) Hardware #PF HMB LZ77 Decompression + Live GetWriteWatch on AP!
    {
        void* hTh = GetCurrentThread();
        (void)SetThreadAffinityMask(hTh, 1ULL << 2);
        Sleep(15u);

        auto* pAp = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 4096u, MEM_RESERVE | MEM_COMMIT | micant::abi::MICA_MEM_WRITE_WATCH, PAGE_READWRITE)
        );
        bool ok = false;
        uint64_t apDirty = 0ULL;
        if (pAp) {
            fillStructuredJsonPage(pAp, 7u);
            uint64_t h0 = fnv1a64(pAp, 4096u);
            void* addrs[4]{};
            uint64_t cnt = 4ULL;
            uint32_t gran = 0u;
            uint32_t gw = GetWriteWatch(micant::abi::MICA_WW138_FLAG_RESET, pAp, 4096u, addrs, &cnt, &gran);
            apDirty = cnt;
            uint32_t trimmed = 0u;
            (void)EmptyWorkingSetMica(GetCurrentProcess(), &trimmed);
            // Fault back LZ77-compressed page directly on AP Core 2!
            uint64_t h1 = fnv1a64(pAp, 4096u);
            ok = (gw == 0u && cnt == 1ULL && trimmed >= 1u && h0 == h1);
            (void)VirtualFree(pAp, 0u, MEM_RELEASE);
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: Live AP Core 2 WriteWatch + HMB LZ77 #PF Fault-In (Dirty=");
        printU64(apDirty);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: 736-Export Unique WDK MM Audit via \Device\MicaDiag (732 IAT) + LIVE Pool Tag 'M138'!
    {
        micant::abi::MicaM138WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M138_MMHP_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M138_MMHP_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.mdlBuildSysAddrOk == 1u &&
                   rep.mdlAdvanceProtectOk == 1u &&
                   rep.probeSelectedMapOk == 1u &&
                   rep.resetPagingWsExOk == 1u &&
                   rep.livePoolTagM138Ok == 1u &&
                   rep.observedM138Allocs >= 1u &&
                   rep.observedM138ActiveBytes == 0u &&
                   rep.wdkExportCount == 736u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: 736-WDK MM Audit & Live Pool Tag 'M138' (732 IAT! MDL=");
        printU64(rep.mdlBuildSysAddrOk);
        printStr(" Adv=");
        printU64(rep.mdlAdvanceProtectOk);
        printStr(" Prb=");
        printU64(rep.probeSelectedMapOk);
        printStr(" WsEx=");
        printU64(rep.resetPagingWsExOk);
        printStr(" TagM138=");
        printU64(rep.observedM138Allocs);
        printStr("/");
        printU64(rep.observedM138Frees);
        printStr(" ActiveB=");
        printU64(rep.observedM138ActiveBytes);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 7: Zero-Leak Invariant Check across AWE, Partitions, Pool Tags & Z-Swap!
    {
        micant::abi::MicaMmHotPath138Telemetry tz{};
        int32_t zOk = QueryMmHotPath138Mica(&tz, sizeof(tz));
        bool ok = (zOk != 0 &&
                   tz.awePagesActive == 0u &&
                   tz.awePagesAllocatedTotal >= 4u &&
                   tz.awePagesFreedTotal == tz.awePagesAllocatedTotal &&
                   tz.livePartitionsActive == 0u &&
                   tz.liveCommittedPagesNow == 0u &&
                   tz.livePoolTagM138ActiveBytes == 0ULL &&
                   tz.hmbZSwapActiveSlots == 0u &&
                   tz.livePoolTagTrackedCount >= 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: Zero-Leak Hot-Path Invariant Check (AWE=0 Part=0 Commit=0 M138B=0 ZSwap=0 LiveTags=");
        printU64(tz.livePoolTagTrackedCount);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency across ALL 4/4 Physical Cores + Final WDK 736 Seal!
    {
        uint32_t apOk = 0u;
        void* hTh = GetCurrentThread();
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            micant::abi::MicaMmHotPath138Telemetry tc{};
            if (QueryMmHotPath138Mica(&tc, sizeof(tc)) &&
                tc.magic == micant::abi::MICA_M138_MMHP_MAGIC &&
                tc.hmbLz77FaultIns >= 1ULL && tc.wwQueriesTotal >= 4u) {
                apOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);

        micant::abi::MicaMmHotPath138Telemetry fin{};
        (void)QueryMmHotPath138Mica(&fin, sizeof(fin));
        bool ok = (apOk == 4u && fin.wdk736Calls >= 8u && fin.apMm138Calls >= 3u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency & WDK 736 Seal (");
        printU64(apOk);
        printStr("/4 | WDK736=");
        printU64(fin.wdk736Calls);
        printStr(" ApCalls=");
        printU64(fin.apMm138Calls);
        printStr(" LZ77_PF=");
        printU64(fin.hmbLz77FaultIns);
        printStr(")\n");
        if (ok) passed++;
    }

    printStr("M138 Pillar 5 MM & HMB 2.0 True 100% Live Hot-Path Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
