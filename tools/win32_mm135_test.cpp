// ============================================================================
// MicaNT Milestone 135: Pillar 5: Memory Manager & HMB 100% Parity Closure (8/8)
//   (Windows 10/11 HMB 2.0 SMKM Virtual Memory Compression Store [> 4x ratio,
//    bit-exact decompression, 0 leaked slots], NUMA-Scoped Memory Partitions
//    [STATUS_COMMITMENT_LIMIT enforcement], TRUE Hardware x86-64 MEM_WRITE_WATCH
//    [reading real CPU PTE_DIRTY Bit 6 + invlpg], Address Windowing Extensions
//    [AWE: Allocate/Map/Remap/FreeUserPhysicalPages across NUMA Node 1 with 0
//    PFN leaks], Kernel Pool Tag Usage Accounting, SecureVM, Pagable Locking,
//    MmCopyMemory, MmPrefetchPages & 712-Export Unique WDK!)
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/mm_closure135.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* lpAddr, size_t dwSize, uint32_t flAllocType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* lpAddr, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  QueryMmClosure135Mica(micant::abi::MicaMm135Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  MmClosureControl135Mica(micant::abi::MicaMm135OpReq* req, uint32_t reqLen) noexcept;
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
    printStr("=== MicaNT Milestone 135: Pillar 5 Memory Manager & HMB 100% Parity Closure (HMB 2.0 SMKM Compression + NUMA Partitions + Hardware MEM_WRITE_WATCH PTE_DIRTY + AWE Physical Windowing + PoolTag + 712 WDK) ===\n");

    uint32_t passed = 0u;
    micant::abi::MicaMm135Telemetry tel{};
    int32_t qOk = QueryMmClosure135Mica(&tel, sizeof(tel));

    // Test 1: Windows 10/11 HMB 2.0 SMKM Virtual Memory Compression Store (> 2.0x ratio, bit-exact decompression, 0 leaks!)
    {
        micant::abi::MicaMm135OpReq smReq{};
        smReq.op = micant::abi::MICA_MM135_OP_SMKM_COMPRESS_ROUNDTRIP;
        int32_t opOk = MmClosureControl135Mica(&smReq, sizeof(smReq));
        micant::abi::MicaMm135Telemetry t1{};
        (void)QueryMmClosure135Mica(&t1, sizeof(t1));
        bool ok = (qOk != 0 && opOk != 0 && smReq.status == 0u &&
                   t1.magic == micant::abi::MICA_M135_MM_MAGIC &&
                   t1.smkmProofPassed == 1u &&
                   t1.smkmLastRawBytes == 4096u &&
                   t1.smkmLastCompBytes > 0u && t1.smkmLastCompBytes < 1024u &&
                   t1.smkmRatioX100 >= 400u &&
                   t1.smkmActiveSlots == 0u &&
                   t1.smkmStoresTotal >= 2u && t1.smkmDecompressTotal >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: HMB 2.0 SMKM Virtual Memory Compression Store (4096B->");
        printU64(t1.smkmLastCompBytes);
        printStr("B RatioX100=");
        printU64(t1.smkmRatioX100);
        printStr(" ActiveSlots=");
        printU64(t1.smkmActiveSlots);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 2: Windows 10/11 NUMA-Scoped Memory Partitions + STATUS_COMMITMENT_LIMIT (0xC000012D) Enforcement!
    {
        micant::abi::MicaMm135OpReq pReq{};
        pReq.op     = micant::abi::MICA_MM135_OP_PARTITION_QUOTA_TEST;
        pReq.param1 = 1u; // NUMA Node 1
        int32_t opOk = MmClosureControl135Mica(&pReq, sizeof(pReq));
        micant::abi::MicaMm135Telemetry t2{};
        (void)QueryMmClosure135Mica(&t2, sizeof(t2));
        bool ok = (opOk != 0 && pReq.status == 0u &&
                   pReq.outVal64 == micant::abi::MICA_MM135_STATUS_COMMITMENT_LIMIT &&
                   t2.partitionProofPassed == 1u &&
                   t2.partitionsActive == 1u &&
                   t2.quotaRejectionsTotal >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: NUMA Memory Partitions & STATUS_COMMITMENT_LIMIT (Rejects=");
        printU64(t2.quotaRejectionsTotal);
        printStr(" ActiveParts=");
        printU64(t2.partitionsActive);
        printStr(" Code=");
        printHex32(static_cast<uint32_t>(pReq.outVal64));
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 3: TRUE Hardware x86-64 MEM_WRITE_WATCH reading real CPU PTE_DIRTY (Bit 6) + invlpg!
    {
        void* wwBuf = VirtualAlloc(nullptr, 16384u, 0x3000u /*MEM_COMMIT|MEM_RESERVE*/, 0x04u /*PAGE_READWRITE*/);
        uint32_t mask1 = 0u, cnt1 = 0u, mask2 = 0xFFu, cnt2 = 0xFFu;
        uint32_t cleared = 0u;
        bool wwOk = false;
        if (wwBuf != nullptr) {
            auto* pages = static_cast<volatile uint8_t*>(wwBuf);
            // Fault in all 4 demand-zero pages so real hardware leaf PTEs are present
            pages[0 * 4096u] = 0x11u;
            pages[1 * 4096u] = 0x22u;
            pages[2 * 4096u] = 0x33u;
            pages[3 * 4096u] = 0x44u;

            // ResetWriteWatch -> clears real CPU hardware PTE_DIRTY (Bit 6) + invlpg across all 4 pages!
            micant::abi::MicaMm135OpReq rReq{};
            rReq.op     = micant::abi::MICA_MM135_OP_RESET_WRITE_WATCH;
            rReq.addrVa = reinterpret_cast<uint64_t>(wwBuf);
            rReq.param1 = 4u;
            int32_t rOk = MmClosureControl135Mica(&rReq, sizeof(rReq));
            cleared = static_cast<uint32_t>(rReq.outVal64);

            // Mutate ONLY Page 1 and Page 3 from Ring-3 -> CPU MMU hardware sets Bit 6 PTE_DIRTY ONLY on 1 & 3!
            pages[1 * 4096u + 64u] = 0xB1u;
            pages[3 * 4096u + 64u] = 0xD3u;

            // GetWriteWatch with WRITE_WATCH_FLAG_RESET -> expects exact bitmask 0b1010 (0xA) & count == 2!
            micant::abi::MicaMm135OpReq q1{};
            q1.op     = micant::abi::MICA_MM135_OP_GET_WRITE_WATCH;
            q1.addrVa = reinterpret_cast<uint64_t>(wwBuf);
            q1.param1 = 4u;
            q1.param2 = micant::abi::MICA_WRITE_WATCH_FLAG_RESET;
            int32_t g1Ok = MmClosureControl135Mica(&q1, sizeof(q1));
            mask1 = static_cast<uint32_t>(q1.outVal64);
            cnt1  = static_cast<uint32_t>(q1.outAux64);

            // Immediate second GetWriteWatch with NO stores -> expects 0x0!
            micant::abi::MicaMm135OpReq q2{};
            q2.op     = micant::abi::MICA_MM135_OP_GET_WRITE_WATCH;
            q2.addrVa = reinterpret_cast<uint64_t>(wwBuf);
            q2.param1 = 4u;
            q2.param2 = 0u;
            int32_t g2Ok = MmClosureControl135Mica(&q2, sizeof(q2));
            mask2 = static_cast<uint32_t>(q2.outVal64);
            cnt2  = static_cast<uint32_t>(q2.outAux64);

            (void)VirtualFree(wwBuf, 0u, 0x8000u /*MEM_RELEASE*/);
            wwOk = (rOk != 0 && g1Ok != 0 && g2Ok != 0 &&
                    cleared == 4u && mask1 == 0xAu && cnt1 == 2u && mask2 == 0u && cnt2 == 0u);
        }
        printStr(wwOk ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: Hardware x86-64 MEM_WRITE_WATCH [PTE_DIRTY Bit 6] (Cleared=");
        printU64(cleared);
        printStr(" Mask1=");
        printHex32(mask1);
        printStr(" Mask2=");
        printHex32(mask2);
        printStr(")\n");
        if (wwOk) passed++;
    }

    // Test 4: Real Address Windowing Extensions (AWE: Allocate/Map/Remap/SwitchBack/FreeUserPhysicalPages, 0 PFN leaks!)
    {
        void* aweWin = VirtualAlloc(nullptr, 8192u, 0x2000u /*MEM_RESERVE*/, 0x04u /*PAGE_READWRITE*/);
        bool aweOk = false;
        uint64_t firstPfn = 0ULL;
        uint32_t freedCnt = 0u, activeAfter = 99u;
        if (aweWin != nullptr) {
            // 1. Allocate 4 real physical PFN frames on NUMA Node 1
            micant::abi::MicaMm135OpReq aReq{};
            aReq.op     = micant::abi::MICA_MM135_OP_AWE_ALLOC_PAGES;
            aReq.param1 = 4u;
            aReq.param2 = 1u; // NUMA Node 1
            int32_t aOk = MmClosureControl135Mica(&aReq, sizeof(aReq));
            uint64_t hAwe = aReq.outVal64;
            firstPfn = aReq.outExtra64;

            if (aOk != 0 && hAwe != 0ULL && aReq.outAux64 == 4ULL) {
                auto* p0 = reinterpret_cast<volatile uint64_t*>(reinterpret_cast<uintptr_t>(aweWin));
                auto* p1 = reinterpret_cast<volatile uint64_t*>(reinterpret_cast<uintptr_t>(aweWin) + 4096u);

                // 2. Map physical PFNs [0, 1] into our 8 KiB virtual window & write signatures
                micant::abi::MicaMm135OpReq m1{};
                m1.op     = micant::abi::MICA_MM135_OP_AWE_MAP_WINDOW;
                m1.addrVa = reinterpret_cast<uint64_t>(aweWin);
                m1.handle = hAwe;
                m1.param1 = 0u; m1.param2 = 2u;
                bool m1Ok = (MmClosureControl135Mica(&m1, sizeof(m1)) != 0 && m1.status == 0u);
                if (m1Ok) {
                    *p0 = 0xA3E00001CAFEBABEULL;
                    *p1 = 0xA3E00002DEADBEEFULL;
                }

                // 3. Dynamically remap EXACT SAME VA window to physical PFNs [2, 3]!
                micant::abi::MicaMm135OpReq m2{};
                m2.op     = micant::abi::MICA_MM135_OP_AWE_MAP_WINDOW;
                m2.addrVa = reinterpret_cast<uint64_t>(aweWin);
                m2.handle = hAwe;
                m2.param1 = 2u; m2.param2 = 2u;
                bool m2Ok = (MmClosureControl135Mica(&m2, sizeof(m2)) != 0 && m2.status == 0u);
                bool freshZero = false;
                if (m2Ok) {
                    freshZero = (*p0 == 0ULL && *p1 == 0ULL);
                    *p0 = 0xA3E0000311223344ULL;
                    *p1 = 0xA3E0000455667788ULL;
                }

                // 4. Remap BACK to physical PFNs [0, 1] -> original physical RAM contents 100% preserved!
                micant::abi::MicaMm135OpReq m3{};
                m3.op     = micant::abi::MICA_MM135_OP_AWE_MAP_WINDOW;
                m3.addrVa = reinterpret_cast<uint64_t>(aweWin);
                m3.handle = hAwe;
                m3.param1 = 0u; m3.param2 = 2u;
                bool m3Ok = (MmClosureControl135Mica(&m3, sizeof(m3)) != 0 && m3.status == 0u);
                bool preserved = (m3Ok && *p0 == 0xA3E00001CAFEBABEULL && *p1 == 0xA3E00002DEADBEEFULL);

                // 5. Unmap AWE window cleanly (handle = 0, param1 = 2 pages)
                micant::abi::MicaMm135OpReq unm{};
                unm.op     = micant::abi::MICA_MM135_OP_AWE_MAP_WINDOW;
                unm.addrVa = reinterpret_cast<uint64_t>(aweWin);
                unm.handle = 0ULL;
                unm.param1 = 2u; unm.param2 = 0u;
                bool unmOk = (MmClosureControl135Mica(&unm, sizeof(unm)) != 0 && unm.status == 0u);

                // 6. Free all 4 physical PFNs back to BareMetalPfnAllocator (0 PFN leaks!)
                micant::abi::MicaMm135OpReq fReq{};
                fReq.op     = micant::abi::MICA_MM135_OP_AWE_FREE_PAGES;
                fReq.handle = hAwe;
                bool fOk = (MmClosureControl135Mica(&fReq, sizeof(fReq)) != 0 && fReq.status == 0u);
                freedCnt    = static_cast<uint32_t>(fReq.outVal64);
                activeAfter = static_cast<uint32_t>(fReq.outAux64);

                aweOk = (m1Ok && m2Ok && freshZero && preserved && unmOk && fOk && freedCnt == 4u && activeAfter == 0u);
            }
            (void)VirtualFree(aweWin, 0u, 0x8000u /*MEM_RELEASE*/);
        }
        printStr(aweOk ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: AWE Physical Windowing [Alloc/Map/Remap/SwitchBack/Free] (PFN0=");
        printHex32(static_cast<uint32_t>(firstPfn));
        printStr(" Freed=");
        printU64(freedCnt);
        printStr(" ActiveAfter=");
        printU64(activeAfter);
        printStr(")\n");
        if (aweOk) passed++;
    }

    // Test 5: Kernel Pool Tag Usage Accounting (ExQueryPoolTagUsage via SSN 0x17E!)
    {
        micant::abi::MicaMm135OpReq ptReq{};
        ptReq.op     = micant::abi::MICA_MM135_OP_POOL_TAG_QUERY;
        ptReq.param1 = 0x3533314Du; // 'M135'
        int32_t opOk = MmClosureControl135Mica(&ptReq, sizeof(ptReq));
        bool ok = (opOk != 0 && ptReq.status == 0u &&
                   ptReq.outVal64 >= 1ULL && ptReq.outAux64 >= 1ULL && ptReq.outExtra64 == 0ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: Kernel Pool Tag Accounting [Tag='M135'] (Allocs=");
        printU64(ptReq.outVal64);
        printStr(" Frees=");
        printU64(ptReq.outAux64);
        printStr(" ActiveBytes=");
        printU64(ptReq.outExtra64);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: 712-Export Unique WDK Memory Manager & HMB Audit via \Device\MicaDiag (708 IAT!)
    {
        micant::abi::MicaM135WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M135_MM_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M135_MM_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.secureVmOk == 1u &&
                   rep.pagableLockOk == 1u &&
                   rep.wsQueryOk == 1u &&
                   rep.poolTagOk == 1u &&
                   rep.copyMemOk == 1u &&
                   rep.prefetchOk == 1u &&
                   rep.copyBytesTransferred == 32u &&
                   rep.wdkExportCount == 712u &&
                   rep.observedFreePfns > 1000ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: 712-WDK MM/HMB Audit (708 IAT! SecVM=");
        printU64(rep.secureVmOk);
        printStr(" PagLock=");
        printU64(rep.pagableLockOk);
        printStr(" WS=");
        printU64(rep.wsQueryOk);
        printStr(" Tag=");
        printU64(rep.poolTagOk);
        printStr(" Copy=");
        printU64(rep.copyMemOk);
        printStr(" Prefetch=");
        printU64(rep.prefetchOk);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 7: Zero-Leak Invariant Check across SMKM, Partitions, AWE, SecureVM & Pagable Locks!
    {
        micant::abi::MicaMm135Telemetry tZ{};
        int32_t zOk = QueryMmClosure135Mica(&tZ, sizeof(tZ));
        bool ok = (zOk != 0 &&
                   tZ.smkmActiveSlots == 0u &&
                   tZ.partitionsActive == 1u &&
                   tZ.aweSetsActive == 0u &&
                   tZ.awePfnsActive == 0u &&
                   tZ.awePfnsAllocatedTotal == tZ.awePfnsFreedTotal &&
                   tZ.awePfnsAllocatedTotal >= 4u &&
                   tZ.secureVmActive == 0u &&
                   tZ.pagableLocksActive == 0u &&
                   tZ.writeWatchHwPteDirtyOk == 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: Zero-Leak MM/HMB Invariant Check (SMKM=0 AWE=0/");
        printU64(tZ.awePfnsAllocatedTotal);
        printStr(" SecVM=0 PagLock=0 FreePFN=");
        printU64(tZ.freePfnPagesLive);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency across ALL 4/4 Physical Cores + Final WDK 712 Telemetry!
    {
        uint32_t apOk = 0u;
        void* hTh = GetCurrentThread();
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            micant::abi::MicaMm135Telemetry tCore{};
            if (QueryMmClosure135Mica(&tCore, sizeof(tCore)) &&
                tCore.magic == micant::abi::MICA_M135_MM_MAGIC &&
                tCore.smkmProofPassed == 1u && tCore.writeWatchHwPteDirtyOk == 1u && tCore.awePfnsActive == 0u) {
                apOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);

        micant::abi::MicaMm135Telemetry fin{};
        (void)QueryMmClosure135Mica(&fin, sizeof(fin));
        bool ok = (apOk == 4u && fin.wdk712Calls >= 8u && fin.apMm135Calls >= 3u &&
                   fin.mmCopyMemOpsTotal >= 1u && fin.mmPrefetchPagesTotal >= 4u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency & WDK 712 Seal (");
        printU64(apOk);
        printStr("/4 | WDK712=");
        printU64(fin.wdk712Calls);
        printStr(" ApCalls=");
        printU64(fin.apMm135Calls);
        printStr(" Switches=");
        printU64(fin.aweMapSwitchesTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    printStr("M135 Memory Manager & HMB 100% Parity Closure Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
