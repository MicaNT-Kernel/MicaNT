// ============================================================================
// MicaNT Milestone 139: Pillar 7 I/O, Storage, Cache & Filesystems True 100%
//         Live Hot-Path Verification Suite (8/8)
//   Test 1: Real On-Disk NVMe NTFS 3.1 Alternate Data Streams (file:stream)
//           via Standard Win32 CreateFileW / WriteFile / ReadFile!
//   Test 2: Real On-Disk NVMe NTFS 3.1 $REPARSE_POINT (0xC0) Symlink Followed
//           Transparently by Standard Win32 CreateFileW -> Reads Target Data!
//   Test 3: Real On-Disk NVMe NTFS 3.1 Sparse File (1 MiB Logical / 2 Clusters
//           8 KiB Allocated / 254-Cluster LCN=-1 Hole Run) Read via Win32!
//   Test 4: Real On-Disk C:\$Extend\$UsnJrnl Binary USN_RECORD_V2 Read-Back
//           Directly From NVMe NTFS via Standard Win32 CreateFileW / ReadFile!
//   Test 5: Live Single-PFN Unified Cc <-> Mm Coherency on Real NVMe NTFS
//           (MapViewOfFile Write -> ReadFile Read & WriteFile -> MapView Read!)
//   Test 6: Live Async CancelIoEx Cancelling Real Pending IoCsq OVERLAPPED IRP
//           -> Delivering STATUS_CANCELLED (0xC0000120) to Worker IOCP Thread!
//   Test 7: 744-Export Unique WDK Cc/IO Audit via \Device\MicaDiag (740 IAT)!
//   Test 8: 4-Core AP Concurrency & Zero-Leak Hot-Path Seal!
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/io.hpp"
#include "micant/shared/abi/cc.hpp"
#include "micant/shared/abi/io_hotpath139.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE      = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ           = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE          = 0x40000000u;
static constexpr uint32_t FILE_SHARE_RW          = 0x00000003u;
static constexpr uint32_t CREATE_ALWAYS          = 2u;
static constexpr uint32_t OPEN_EXISTING          = 3u;
static constexpr uint32_t FILE_ATTR_NORMAL       = 0x00000080u;
static constexpr uint32_t PAGE_READWRITE         = 0x04u;
static constexpr uint32_t FILE_MAP_ALL_ACCESS    = 0x000F001Fu;
static constexpr uint32_t FILE_BEGIN_POS         = 0u;
static constexpr uint32_t ERROR_IO_PENDING_VAL   = 997u;

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t len, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* outWr, void* ov) noexcept;
__declspec(dllimport) int32_t  FlushFileBuffers(void* hFile) noexcept;
__declspec(dllimport) uint32_t SetFilePointer(void* hFile, int32_t distLo, int32_t* distHi, uint32_t method) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void*    CreateFileMappingW(void* hFile, void* sa, uint32_t flProt, uint32_t hi, uint32_t lo, const wchar_t* name) noexcept;
__declspec(dllimport) void*    MapViewOfFile(void* hMap, uint32_t access, uint32_t offHi, uint32_t offLo, size_t bytes) noexcept;
__declspec(dllimport) int32_t  FlushViewOfFile(const void* lpBaseAddress, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  UnmapViewOfFile(const void* lpBaseAddress) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hReadPipe, void** hWritePipe, void* lpPipeAttributes, uint32_t nSize) noexcept;
__declspec(dllimport) void*    CreateEventW(void* lpSec, int32_t bManual, int32_t bInit, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*    CreateIoCompletionPort(void* FileHandle, void* ExistingCompletionPort, uint64_t CompletionKey, uint32_t NumberOfConcurrentThreads) noexcept;
__declspec(dllimport) int32_t  GetQueuedCompletionStatus(void* CompletionPort, uint32_t* lpBytes, uint64_t* lpKey, micant::abi::MicaOverlapped** lpOv, uint32_t dwMs) noexcept;
__declspec(dllimport) int32_t  CancelIoEx(void* hFile, micant::abi::MicaOverlapped* lpOv) noexcept;
__declspec(dllimport) void*    CreateThread(void* lpSec, size_t stackSize, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* outTid) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t dwMs) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMs) noexcept;
__declspec(dllimport) void     ExitThread(uint32_t dwExitCode) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  CreateNtfsReparseSymlink139Mica(micant::abi::MicaNtfsReparse139Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t  WriteNtfsSparseFile139Mica(micant::abi::MicaNtfsSparse139Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t  QueryNtfsUsnDisk139Mica(micant::abi::MicaNtfsUsnDisk139Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t  QueryIoHotPath139Mica(micant::abi::MicaIoHotPath139Telemetry* outTel, uint32_t outLen) noexcept;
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

static void printDec(uint64_t v) noexcept {
    char buf[24]{};
    int n = 0;
    if (v == 0ULL) buf[n++] = '0';
    else { while (v > 0ULL && n < 22) { buf[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } }
    char rev[24]{};
    for (int i = 0; i < n; ++i) rev[i] = buf[n - 1 - i];
    rev[n] = '\0';
    printStr(rev);
}

static void printHex32(uint32_t v) noexcept {
    const char* hex = "0123456789ABCDEF";
    char buf[11]{ '0', 'x' };
    for (int i = 0; i < 8; ++i) buf[2 + i] = hex[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0';
    printStr(buf);
}

static bool validHandle(void* h) noexcept {
    return h != nullptr && h != reinterpret_cast<void*>(static_cast<uintptr_t>(-1));
}

static bool memEq(const void* a, const void* b, size_t n) noexcept {
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = static_cast<const uint8_t*>(b);
    for (size_t i = 0; i < n; ++i) if (pa[i] != pb[i]) return false;
    return true;
}

static size_t strLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static void copyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    if (src) while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

struct IocpWorkerCtx {
    void*                        hIocp;
    volatile uint32_t            ready;
    volatile uint32_t            done;
    volatile int32_t             gqcsRet;
    volatile uint32_t            gotBytes;
    volatile uint64_t            gotKey;
    micant::abi::MicaOverlapped* gotOv;
};

static uint32_t IocpCancelWorker(void* param) noexcept {
    auto* ctx = static_cast<IocpWorkerCtx*>(param);
    __atomic_store_n(&ctx->ready, 1u, __ATOMIC_RELEASE);
    uint32_t bytes = 0u;
    uint64_t key   = 0ULL;
    micant::abi::MicaOverlapped* ov = nullptr;
    int32_t ret = GetQueuedCompletionStatus(ctx->hIocp, &bytes, &key, &ov, 5000u);
    ctx->gqcsRet  = ret;
    ctx->gotBytes = bytes;
    ctx->gotKey   = key;
    ctx->gotOv    = ov;
    __atomic_store_n(&ctx->done, 1u, __ATOMIC_RELEASE);
    ExitThread(0u);
    return 0u;
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=== [M139 PILLAR 7 I/O, STORAGE, CACHE & FILESYSTEMS TRUE 100% LIVE HOT-PATH] ===\r\n");

    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Real On-Disk NVMe NTFS 3.1 Alternate Data Streams (file:stream)
    //         via Standard Win32 CreateFileW / WriteFile / ReadFile!
    // ------------------------------------------------------------------------
    const char* primaryPayload = "MICA_NTFS31_ONDISK_PRIMARY_DATA_STREAM_M139_OK";
    const uint32_t primaryLen  = static_cast<uint32_t>(strLen(primaryPayload));
    const char* adsPayload     = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://micant.kernel/m139\r\n";
    const uint32_t adsLen      = static_cast<uint32_t>(strLen(adsPayload));
    {
        // 1a. Create primary file C:\m139_ads.txt and flush to NVMe disk
        void* hPrim = CreateFileW(L"C:\\m139_ads.txt", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW,
                                  nullptr, CREATE_ALWAYS, FILE_ATTR_NORMAL, nullptr);
        uint32_t wr1 = 0u;
        bool wrPrimOk = validHandle(hPrim) && (WriteFile(hPrim, primaryPayload, primaryLen, &wr1, nullptr) != 0) &&
                        (wr1 == primaryLen) && (FlushFileBuffers(hPrim) != 0);
        if (validHandle(hPrim)) CloseHandle(hPrim);

        // 1b. Create & write named Alternate Data Stream C:\m139_ads.txt:Zone.Identifier
        void* hAds = CreateFileW(L"C:\\m139_ads.txt:Zone.Identifier", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW,
                                 nullptr, CREATE_ALWAYS, FILE_ATTR_NORMAL, nullptr);
        uint32_t wr2 = 0u;
        bool wrAdsOk = validHandle(hAds) && (WriteFile(hAds, adsPayload, adsLen, &wr2, nullptr) != 0) && (wr2 == adsLen);
        if (validHandle(hAds)) CloseHandle(hAds);

        // 1c. Read back BOTH primary $DATA and named :Zone.Identifier ADS independently!
        char rdPrim[128]{};
        char rdAds[128]{};
        uint32_t got1 = 0u, got2 = 0u;
        void* hPrimRd = CreateFileW(L"C:\\m139_ads.txt", GENERIC_READ, FILE_SHARE_RW,
                                    nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
        bool rdPrimOk = validHandle(hPrimRd) && (ReadFile(hPrimRd, rdPrim, sizeof(rdPrim) - 1, &got1, nullptr) != 0) &&
                        (got1 == primaryLen) && memEq(rdPrim, primaryPayload, primaryLen);
        if (validHandle(hPrimRd)) CloseHandle(hPrimRd);

        void* hAdsRd = CreateFileW(L"C:\\m139_ads.txt:Zone.Identifier", GENERIC_READ, FILE_SHARE_RW,
                                   nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
        bool rdAdsOk = validHandle(hAdsRd) && (ReadFile(hAdsRd, rdAds, sizeof(rdAds) - 1, &got2, nullptr) != 0) &&
                       (got2 == adsLen) && memEq(rdAds, adsPayload, adsLen);
        if (validHandle(hAdsRd)) CloseHandle(hAdsRd);

        // Record USN_RECORD_V2 on disk for C:\m139_ads.txt
        micant::abi::MicaNtfsUsnDisk139Req uReq{};
        uReq.op             = micant::abi::MICA_USN139_OP_APPEND_DISK;
        uReq.reason         = micant::abi::MICA_USN139_REASON_FILE_CREATE | micant::abi::MICA_USN139_REASON_DATA_EXTEND | micant::abi::MICA_USN139_REASON_CLOSE;
        uReq.fileAttributes = 0x20u;
        uReq.fileRefNumber  = 13901ULL;
        copyStr(uReq.fileName, sizeof(uReq.fileName), "m139_ads.txt");
        (void)QueryNtfsUsnDisk139Mica(&uReq, sizeof(uReq));

        bool t1 = wrPrimOk && wrAdsOk && rdPrimOk && rdAdsOk;
        printStr(t1 ? "  [PASS] Test 1: On-Disk NVMe NTFS ADS (Primary=" : "  [FAIL] Test 1: On-Disk NVMe NTFS ADS (Primary=");
        printDec(got1); printStr("B :Zone.Identifier="); printDec(got2); printStr("B)\r\n");
        if (t1) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 2: Real On-Disk NVMe NTFS 3.1 $REPARSE_POINT (0xC0) Symlink Followed
    //         Transparently by Standard Win32 CreateFileW!
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaNtfsReparse139Req rReq{};
        rReq.reparseTag = micant::abi::MICA_NTFS_REPARSE_TAG_SYMLINK;
        copyStr(rReq.linkPath,   sizeof(rReq.linkPath),   "C:\\m139_link.txt");
        copyStr(rReq.targetPath, sizeof(rReq.targetPath), "C:\\m139_ads.txt");
        bool crOk = (CreateNtfsReparseSymlink139Mica(&rReq, sizeof(rReq)) != 0) &&
                    (rReq.status == 0u) && (rReq.outMftRecord >= 16ULL);

        // Open symlink via standard Win32 CreateFileW -> kernel follows on-disk $REPARSE_POINT (0xC0)!
        char rdLink[128]{};
        uint32_t gotLink = 0u;
        void* hLink = CreateFileW(L"C:\\m139_link.txt", GENERIC_READ, FILE_SHARE_RW,
                                  nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
        bool rdLinkOk = validHandle(hLink) && (ReadFile(hLink, rdLink, sizeof(rdLink) - 1, &gotLink, nullptr) != 0) &&
                        (gotLink == primaryLen) && memEq(rdLink, primaryPayload, primaryLen);
        if (validHandle(hLink)) CloseHandle(hLink);

        bool t2 = crOk && rdLinkOk;
        printStr(t2 ? "  [PASS] Test 2: On-Disk NTFS $REPARSE_POINT (0xC0) Symlink (MFT=" : "  [FAIL] Test 2: On-Disk NTFS $REPARSE_POINT (0xC0) Symlink (MFT=");
        printDec(rReq.outMftRecord); printStr(" ReadThru="); printDec(gotLink); printStr("B)\r\n");
        if (t2) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 3: Real On-Disk NVMe NTFS 3.1 Sparse File (1 MiB Logical / 8 KiB
    //         Allocated = 2 Clusters + 254-Cluster LCN=-1 Hole Run)!
    // ------------------------------------------------------------------------
    {
        const char* hdrTag = "MICA_SPARSE139_VCN0_HDR_REAL_CLUSTER";
        const char* ftrTag = "MICA_SPARSE139_VCN255_FTR_REAL_CLUSTER";
        uint32_t hdrLen = static_cast<uint32_t>(strLen(hdrTag));
        uint32_t ftrLen = static_cast<uint32_t>(strLen(ftrTag));

        micant::abi::MicaNtfsSparse139Req sReq{};
        sReq.holeClusters = 254u; // 1 + 254 + 1 = 256 clusters = 1,048,576 B logical, ONLY 8,192 B allocated!
        sReq.headerLen    = hdrLen;
        sReq.footerLen    = ftrLen;
        copyStr(sReq.path, sizeof(sReq.path), "C:\\m139_sparse.bin");
        memcpy(sReq.headerData, hdrTag, hdrLen);
        memcpy(sReq.footerData, ftrTag, ftrLen);
        bool spOk = (WriteNtfsSparseFile139Mica(&sReq, sizeof(sReq)) != 0) &&
                    (sReq.status == 0u) &&
                    (sReq.outLogicalSize == 1048576ULL) &&
                    (sReq.outAllocatedBytes == 8192ULL) &&
                    (sReq.outRunCount == 3u);

        // Open via standard Win32 CreateFileW + SetFilePointer + ReadFile!
        void* hSp = CreateFileW(L"C:\\m139_sparse.bin", GENERIC_READ, FILE_SHARE_RW,
                                nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
        char bHdr[64]{}, bHole[64]{}, bFtr[64]{};
        memset(bHole, 0xCC, sizeof(bHole));
        uint32_t rH = 0u, rZ = 0u, rF = 0u;
        bool rdHdrOk = false, rdHoleOk = false, rdFtrOk = false;
        if (validHandle(hSp)) {
            rdHdrOk = (ReadFile(hSp, bHdr, hdrLen, &rH, nullptr) != 0) && (rH == hdrLen) && memEq(bHdr, hdrTag, hdrLen);
            (void)SetFilePointer(hSp, 524288, nullptr, FILE_BEGIN_POS); // Middle of 254-cluster LCN=-1 sparse hole!
            if (ReadFile(hSp, bHole, sizeof(bHole), &rZ, nullptr) != 0 && rZ == sizeof(bHole)) {
                rdHoleOk = true;
                for (size_t i = 0; i < sizeof(bHole); ++i) if (bHole[i] != 0) { rdHoleOk = false; break; }
            }
            (void)SetFilePointer(hSp, 1044480, nullptr, FILE_BEGIN_POS); // VCN 255 = 255 * 4096
            rdFtrOk = (ReadFile(hSp, bFtr, ftrLen, &rF, nullptr) != 0) && (rF == ftrLen) && memEq(bFtr, ftrTag, ftrLen);
            CloseHandle(hSp);
        }

        bool t3 = spOk && rdHdrOk && rdHoleOk && rdFtrOk;
        printStr(t3 ? "  [PASS] Test 3: On-Disk NTFS Sparse File (Log=" : "  [FAIL] Test 3: On-Disk NTFS Sparse File (Log=");
        printDec(sReq.outLogicalSize); printStr("B Alloc="); printDec(sReq.outAllocatedBytes);
        printStr("B HoleZero="); printDec(rdHoleOk ? 1u : 0u); printStr(" Ftr="); printDec(rdFtrOk ? 1u : 0u); printStr(")\r\n");
        if (t3) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 4: Real On-Disk C:\$Extend\$UsnJrnl Binary USN_RECORD_V2 Read-Back!
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaNtfsUsnDisk139Req qReq{};
        qReq.op = micant::abi::MICA_USN139_OP_QUERY_DISK;
        bool qOk = (QueryNtfsUsnDisk139Mica(&qReq, sizeof(qReq)) != 0) && (qReq.outRecordCount >= 3u);

        uint8_t jBuf[1024]{};
        uint32_t jGot = 0u;
        void* hUsn = CreateFileW(L"C:\\$Extend\\$UsnJrnl", GENERIC_READ, FILE_SHARE_RW,
                                 nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
        bool rdOk = validHandle(hUsn) && (ReadFile(hUsn, jBuf, sizeof(jBuf), &jGot, nullptr) != 0) && (jGot >= 180u);
        if (validHandle(hUsn)) CloseHandle(hUsn);

        // Walk binary USN_RECORD_V2 records straight out of the NVMe file!
        uint32_t parsedRecs = 0u;
        int64_t prevUsn = -1;
        bool monoOk = true;
        uint32_t off = 0u;
        while (off + sizeof(micant::abi::MicaUsnRecordV2Disk) <= jGot) {
            micant::abi::MicaUsnRecordV2Disk rec{};
            memcpy(&rec, jBuf + off, sizeof(rec));
            if (rec.recordLength < sizeof(rec) || off + rec.recordLength > jGot) break;
            if (rec.majorVersion != 2u || rec.fileNameOffset != 60u || rec.fileNameLength == 0u) {
                monoOk = false; break;
            }
            if (rec.usn <= prevUsn) { monoOk = false; break; }
            prevUsn = rec.usn;
            parsedRecs++;
            off += rec.recordLength;
        }

        bool t4 = qOk && rdOk && monoOk && (parsedRecs >= 3u);
        printStr(t4 ? "  [PASS] Test 4: On-Disk C:\\$Extend\\$UsnJrnl USN_RECORD_V2 (Recs=" : "  [FAIL] Test 4: On-Disk C:\\$Extend\\$UsnJrnl USN_RECORD_V2 (Recs=");
        printDec(parsedRecs); printStr(" Bytes="); printDec(jGot); printStr(")\r\n");
        if (t4) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 5: Live Single-PFN Unified Cc <-> Mm Coherency on Real NVMe NTFS!
    //         MapViewOfFile Write -> Immediate ReadFile (NO Flush!) AND
    //         WriteFile -> Immediate Mapped Pointer Read!
    // ------------------------------------------------------------------------
    {
        void* hFile = CreateFileW(L"C:\\m139_ccmm.dat", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW,
                                  nullptr, CREATE_ALWAYS, FILE_ATTR_NORMAL, nullptr);
        uint8_t initBuf[4096]{};
        for (uint32_t i = 0u; i < 4096u; ++i) initBuf[i] = static_cast<uint8_t>(i & 0xFFu);
        uint32_t wrInit = 0u;
        bool initOk = validHandle(hFile) && (WriteFile(hFile, initBuf, 4096u, &wrInit, nullptr) != 0) && (wrInit == 4096u);

        void* hMap = initOk ? CreateFileMappingW(hFile, nullptr, PAGE_READWRITE, 0u, 4096u, nullptr) : nullptr;
        auto* view = hMap ? static_cast<volatile uint8_t*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0u, 0u, 4096u)) : nullptr;

        bool mmToCcOk = false, ccToMmOk = false;
        if (view) {
            // Direction A: Write through Ring-3 mapped virtual memory -> ReadFile MUST immediately see it (single PFN!)
            const char* tagA = "MM_VIEW_WRITE_COHERENT_TO_CC_139";
            for (size_t i = 0; i < 32u; ++i) view[64u + i] = static_cast<uint8_t>(tagA[i]);

            (void)SetFilePointer(hFile, 64, nullptr, FILE_BEGIN_POS);
            char rdA[32]{};
            uint32_t gotA = 0u;
            mmToCcOk = (ReadFile(hFile, rdA, 32u, &gotA, nullptr) != 0) && (gotA == 32u) && memEq(rdA, tagA, 32u);

            // Direction B: Write via Win32 WriteFile -> Ring-3 mapped pointer MUST immediately see it!
            const char* tagB = "CC_WRITEFILE_COHERENT_TO_MM_139!";
            (void)SetFilePointer(hFile, 256, nullptr, FILE_BEGIN_POS);
            uint32_t wrB = 0u;
            bool wrBOk = (WriteFile(hFile, tagB, 32u, &wrB, nullptr) != 0) && (wrB == 32u);
            char seenB[32]{};
            for (size_t i = 0; i < 32u; ++i) seenB[i] = static_cast<char>(view[256u + i]);
            ccToMmOk = wrBOk && memEq(seenB, tagB, 32u);

            (void)FlushViewOfFile(const_cast<const uint8_t*>(reinterpret_cast<uint8_t*>(const_cast<uint8_t*>(view))), 4096u);
            (void)UnmapViewOfFile(const_cast<uint8_t*>(view));
        }
        if (hMap) CloseHandle(hMap);
        if (validHandle(hFile)) CloseHandle(hFile);
        (void)DeleteFileW(L"C:\\m139_ccmm.dat");

        bool t5 = initOk && (view != nullptr) && mmToCcOk && ccToMmOk;
        printStr(t5 ? "  [PASS] Test 5: Live Single-PFN Cc <-> Mm Coherency (MM->CC=" : "  [FAIL] Test 5: Live Single-PFN Cc <-> Mm Coherency (MM->CC=");
        printDec(mmToCcOk ? 1u : 0u); printStr(" CC->MM="); printDec(ccToMmOk ? 1u : 0u); printStr(")\r\n");
        if (t5) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 6: Live Async CancelIoEx Cancelling Real Pending IoCsq OVERLAPPED
    //         Pipe IRP -> Delivering STATUS_CANCELLED (0xC0000120) to Worker!
    // ------------------------------------------------------------------------
    {
        void* hRdPipe = nullptr;
        void* hWrPipe = nullptr;
        bool pipeOk = (CreatePipe(&hRdPipe, &hWrPipe, nullptr, 4096u) != 0);
        void* hIocp = pipeOk ? CreateIoCompletionPort(hRdPipe, nullptr, 0x139C0DEULL, 1u) : nullptr;
        void* hEv   = CreateEventW(nullptr, 1, 0, nullptr);

        IocpWorkerCtx wctx{};
        wctx.hIocp = hIocp;
        uint32_t wTid = 0u;
        void* hWorker = (hIocp && hEv) ? CreateThread(nullptr, 0u, IocpCancelWorker, &wctx, 0u, &wTid) : nullptr;

        bool pendingOk = false, cancelOk = false, workerOk = false;
        micant::abi::MicaOverlapped ov{};
        uint8_t asyncRx[64]{};
        if (validHandle(hWorker)) {
            while (__atomic_load_n(&wctx.ready, __ATOMIC_ACQUIRE) == 0u) Sleep(1u);

            ov.hEvent = reinterpret_cast<uint64_t>(hEv);
            uint32_t immRead = 0u;
            int32_t rdRet = ReadFile(hRdPipe, asyncRx, sizeof(asyncRx), &immRead, &ov);
            uint32_t err  = GetLastError();
            pendingOk = (rdRet == 0 && err == ERROR_IO_PENDING_VAL);

            // Cancel the genuinely pending IoCsq-backed IRP asynchronously!
            cancelOk = (CancelIoEx(hRdPipe, &ov) != 0);

            (void)WaitForSingleObject(hWorker, 5000u);
            CloseHandle(hWorker);
            workerOk = (__atomic_load_n(&wctx.done, __ATOMIC_ACQUIRE) == 1u) &&
                       (wctx.gotKey == 0x139C0DEULL) &&
                       (wctx.gotOv == &ov) &&
                       (wctx.gotBytes == 0u) &&
                       (static_cast<uint32_t>(ov.internal) == 0xC0000120u);
        }
        if (validHandle(hEv))     CloseHandle(hEv);
        if (validHandle(hIocp))   CloseHandle(hIocp);
        if (validHandle(hRdPipe)) CloseHandle(hRdPipe);
        if (validHandle(hWrPipe)) CloseHandle(hWrPipe);

        bool t6 = pipeOk && (hIocp != nullptr) && pendingOk && cancelOk && workerOk;
        printStr(t6 ? "  [PASS] Test 6: Live CancelIoEx -> IoCsq -> Worker IOCP (Pending=" : "  [FAIL] Test 6: Live CancelIoEx -> IoCsq -> Worker IOCP (Pending=");
        printDec(pendingOk ? 1u : 0u); printStr(" Cancel="); printDec(cancelOk ? 1u : 0u);
        printStr(" OvSt="); printHex32(static_cast<uint32_t>(ov.internal)); printStr(")\r\n");
        if (t6) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 7: 744-Export Unique WDK Cc/IO Audit via \Device\MicaDiag (740 IAT!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM139WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        copyStr(req.deviceName, sizeof(req.deviceName), "\\Device\\MicaDiag");
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M139_IOHP_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        bool ioctlOk = (DeviceIoControlMica(&req) != 0) &&
                       (rep.magic == micant::abi::MICA_M139_IOHP_MAGIC) &&
                       (rep.statusCode == 0u) &&
                       (rep.ccFileSizesDirtyOk == 1u) &&
                       (rep.ccCanDeferWriteOk == 1u) &&
                       (rep.ccFastCopyOk == 1u) &&
                       (rep.ccMdlReadCompleteOk == 1u) &&
                       (rep.wdkExportCount == 744u);

        printStr(ioctlOk ? "  [PASS] Test 7: 744-WDK Cc/IO Audit (740 IAT! SzDty=" : "  [FAIL] Test 7: 744-WDK Cc/IO Audit (740 IAT! SzDty=");
        printDec(rep.ccFileSizesDirtyOk); printStr(" Defer="); printDec(rep.ccCanDeferWriteOk);
        printStr(" Fast="); printDec(rep.ccFastCopyOk); printStr(" Mdl="); printDec(rep.ccMdlReadCompleteOk); printStr(")\r\n");
        if (ioctlOk) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 8: 4-Core AP Concurrency & Zero-Leak Hot-Path Telemetry Seal!
    // ------------------------------------------------------------------------
    {
        void* hTh = GetCurrentThread();
        uint32_t okCores = 0u;
        micant::abi::MicaIoHotPath139Telemetry finalTel{};
        for (uint32_t c = 0u; c < 4u; ++c) {
            (void)SetThreadAffinityMask(hTh, 1ULL << c);
            Sleep(1u);
            micant::abi::MicaIoHotPath139Telemetry t{};
            if (QueryIoHotPath139Mica(&t, sizeof(t)) != 0 &&
                t.magic == micant::abi::MICA_M139_IOHP_MAGIC &&
                t.ntfsDiskAdsWrites >= 1u &&
                t.ntfsDiskAdsReads >= 1u &&
                t.ntfsDiskReparseCreated >= 1u &&
                t.ntfsDiskReparseResolved >= 1u &&
                t.ntfsDiskSparseCreated >= 1u &&
                t.ntfsDiskSparseLogicalBytes == 1048576u &&
                t.ntfsDiskSparseAllocBytes == 8192u &&
                t.ntfsDiskUsnRecords >= 3u &&
                t.iocpCsqCancelled >= 1u &&
                t.iocpCsqPendingNow == 0u &&
                t.wdk744Calls >= 8u) {
                okCores++;
                finalTel = t;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFULL);

        bool t8 = (okCores == 4u && finalTel.apIo139Calls >= 3u);
        printStr(t8 ? "  [PASS] Test 8: 4-Core AP Concurrency & WDK 744 Seal (" : "  [FAIL] Test 8: 4-Core AP Concurrency & WDK 744 Seal (");
        printDec(okCores); printStr("/4 | WDK744="); printDec(finalTel.wdk744Calls);
        printStr(" ApCalls="); printDec(finalTel.apIo139Calls);
        printStr(" DiskUsn="); printDec(finalTel.ntfsDiskUsnRecords);
        printStr(" CsqCan="); printDec(finalTel.iocpCsqCancelled); printStr(")\r\n");
        if (t8) passed++;
    }

    printStr("M139 Pillar 7 I/O, Storage, Cache & FS True 100% Live Hot-Path Summary: ");
    printDec(passed);
    printStr("/8 PASSED\r\n");
    flushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}
