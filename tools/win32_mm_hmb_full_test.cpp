/**
 * @file win32_mm_hmb_full_test.cpp
 * @brief Authentic 0-Syscall Native Win32 100% Clean-Room Windows NT x64
 *        Memory Manager (Mm) & VMM Powered by Haven Memory Bus (HMB 2.0) (Milestone 48).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: HMB 2.0 Boot Mount (C:\pagefile.hmb "HAVENMEM" v2.0), GlobalMemoryStatusEx,
 *           & HMB 64-bit Bit-Vector PFN Database Audit.
 *   Test 2: HMB Tier 1a (Zero-Page 1-Bit Dedup) & Tier 1b (Uniform-64 8-Byte Pattern Dedup)
 *           + Transparent Ring-3 Hardware #PF (PTE_TRANSITION) Bit-Exact Restore.
 *   Test 3: HMB Tier 2 (In-RAM Bit-Packed Hybrid Sparse+RLE Z-Swap) + Per-Page
 *           VirtualProtect (PAGE_READONLY) Preservation Across HMB Swap-Out & Swap-In.
 *   Test 4: HMB Tier 3 Real PCIe NVMe 1.4 Bus-Master DMA (C:\pagefile.hmb Direct-Stride)
 *           Incompressible ChaCha20 CSPRNG Swap-Out/Swap-In + VirtualAlloc(MEM_RESET).
 *   Test 5: VirtualLock / VirtualUnlock Pinning Immunity to Working-Set Trim +
 *           FlushViewOfFile Hardware Dirty Page Flush.
 *   Test 6: True Hardware 2 MiB Large Pages (VirtualAlloc MEM_LARGE_PAGES -> PDE.PS == 1)
 *           + Full 2 MiB Stride Verify & 512-PFN Zero-Leak Reclamation.
 *   Test 7: Multi-Core SMP AP Core 2 Live Hardware HMB Transition #PF (NVMe DMA on AP!)
 *           + Zero-Slot-Leak Process Teardown (destroyProcessPml4 frees un-faulted HMB slots!).
 *   Test 8: Live Ring-0 .sys HMB Kernel Pool (ExAllocatePool2/ExFreePool O(1) Bit Reclaim)
 *           + MmAllocateContiguousMemory + MmProbeAndLockPages (\Device\MicaDiag).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/sched_smp.hpp"
#include "micant/shared/abi/kprcb.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) int32_t     SetProcessAffinityMask(void* hProcess, uint64_t dwMask) noexcept;
__declspec(dllimport) int32_t     SwitchToThread() noexcept;
__declspec(dllimport) void*       VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t     VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) int32_t     VirtualProtect(void* lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t* lpflOldProtect) noexcept;
__declspec(dllimport) size_t      VirtualQuery(const void* lpAddress, void* lpBuffer, size_t dwLength) noexcept;
__declspec(dllimport) int32_t     VirtualLock(void* lpAddress, size_t dwSize) noexcept;
__declspec(dllimport) int32_t     VirtualUnlock(void* lpAddress, size_t dwSize) noexcept;
__declspec(dllimport) int32_t     FlushViewOfFile(const void* lpBaseAddress, size_t dwNumberOfBytesToFlush) noexcept;
__declspec(dllimport) int32_t     GlobalMemoryStatusEx(micant::abi::MicaMemoryStatusEx* lpBuffer) noexcept;
__declspec(dllimport) int32_t     EmptyWorkingSetMica(void* hProcess, uint32_t* outPagesTrimmed) noexcept;
__declspec(dllimport) int32_t     QueryHmbMmTelemetryMica(micant::abi::MicaHmbMmTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     GenRandomMica(void* outBuf, uint32_t byteLen) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = reinterpret_cast<uint8_t*>(dst);
    const auto* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static constexpr const wchar_t* SELF_EXE = L"C:\\Windows\\System32\\win32_mm_hmb_full_test.exe";

static char g_lineBuf[512]{};
static uint32_t g_lineLen = 0;

void flushLine(void* hOut) noexcept {
    if (g_lineLen > 0) {
        uint32_t written = 0;
        WriteFile(hOut, g_lineBuf, g_lineLen, &written, nullptr);
        g_lineLen = 0;
    }
}

void printStr(void* hOut, const char* s) noexcept {
    if (!s) return;
    for (uint32_t i = 0; s[i]; ++i) {
        if (g_lineLen + 1 >= sizeof(g_lineBuf)) flushLine(hOut);
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine(hOut);
    }
}

void printU64(void* hOut, uint64_t val) noexcept {
    char buf[32];
    int pos = 0;
    if (val == 0) { buf[pos++] = '0'; }
    else {
        char rev[32]; int r = 0;
        while (val > 0) { rev[r++] = static_cast<char>('0' + (val % 10)); val /= 10; }
        while (r > 0) buf[pos++] = rev[--r];
    }
    buf[pos] = '\0';
    printStr(hOut, buf);
}

void printHex64(void* hOut, uint64_t val) noexcept {
    printStr(hOut, "0x");
    const char* hex = "0123456789ABCDEF";
    char buf[20];
    int pos = 0;
    if (val == 0) { buf[pos++] = '0'; }
    else {
        char rev[20]; int r = 0;
        while (val > 0) { rev[r++] = hex[val & 0xF]; val >>= 4; }
        while (r > 0) buf[pos++] = rev[--r];
    }
    buf[pos] = '\0';
    printStr(hOut, buf);
}

bool containsStr(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (needle[j] == '\0') return true;
    }
    return false;
}

uint64_t fnv1a64(const void* data, size_t len) noexcept {
    const auto* p = static_cast<const uint8_t*>(data);
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(p[i]);
        h *= 0x00000100000001B3ULL;
    }
    return h;
}

void copyAscii(char* dst, const char* src, size_t cap) noexcept {
    size_t i = 0;
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

// Child process mode for Test 7: runs pinned on AP Core 2, triggers real AP Core 2
// hardware HMB Transition #PF (NVMe DMA swap-in!), and exits leaving 4 pages swapped out!
int runApHmbChild() noexcept {
    if (!SetProcessAffinityMask(GetCurrentProcess(), 1ULL << 2)) return 11;
    SwitchToThread();
    uint32_t core = GetCurrentProcessorNumber();
    if (core != 2u) return 12;

    // Allocate 8 private pages (32 KiB)
    constexpr size_t kPages = 8;
    constexpr size_t kBytes = kPages * 4096;
    auto* buf = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kBytes, micant::abi::MICA_MEM_COMMIT | micant::abi::MICA_MEM_RESERVE, micant::abi::MICA_PAGE_READWRITE)
    );
    if (!buf) return 13;

    // Pages 0..3: High-entropy CSPRNG random bytes -> Tier 3 Real NVMe DMA pagefile.hmb!
    for (size_t p = 0; p < 4; ++p) {
        if (!GenRandomMica(buf + p * 4096, 4096)) return 14;
    }
    // Pages 4..7: Sparse + Pattern pages -> will intentionally remain swapped out on ExitProcess!
    auto* p4 = reinterpret_cast<uint64_t*>(buf + 4 * 4096);
    for (size_t i = 0; i < 512; ++i) p4[i] = 0xAABBCCDD11223344ULL; // Tier 1b Pattern
    auto* p5 = reinterpret_cast<uint64_t*>(buf + 5 * 4096);
    for (size_t i = 0; i < 16; ++i) p5[i * 17] = 0x55AA000000000000ULL | i; // Tier 2 Z-Swap
    if (!GenRandomMica(buf + 6 * 4096, 4096)) return 15; // Tier 3 NVMe left swapped on exit!
    if (!GenRandomMica(buf + 7 * 4096, 4096)) return 16; // Tier 3 NVMe left swapped on exit!

    uint64_t expectedHash03 = fnv1a64(buf, 4 * 4096);

    // Trim all 8 pages into HMB 2.0 (bounces once to BSP, bounces right back to AP Core 2!)
    uint32_t trimmed = 0;
    if (!EmptyWorkingSetMica(GetCurrentProcess(), &trimmed) || trimmed < 8u) return 17;

    // Confirm we are back executing on AP Core 2!
    if (GetCurrentProcessorNumber() != 2u) return 18;

    // Read pages 0..3 ON AP CORE 2 -> triggers 4 LIVE HARDWARE #PF PTE_TRANSITION directly on AP Core 2!
    uint64_t actualHash03 = fnv1a64(buf, 4 * 4096);
    if (actualHash03 != expectedHash03) return 19;

    // Deliberately do NOT touch pages 4..7 and do NOT call VirtualFree:
    // destroyProcessPml4 MUST reclaim all 4 remaining swapped HMB slots (0 leaks)!
    return 0;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    const char* cmd = GetCommandLineA();
    if (cmd && containsStr(cmd, "/ap-hmb-child")) {
        ExitProcess(static_cast<uint32_t>(runApHmbChild()));
    }

    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr(hOut, "========================================================================\r\n");
    printStr(hOut, "  MicaNT Milestone 48: 100% Clean-Room NT Mm/VMM Powered by HMB 2.0\r\n");
    printStr(hOut, "  (0 Direct Syscalls | Real NVMe DMA pagefile.hmb | 4-Core SMP Silicon)\r\n");
    printStr(hOut, "========================================================================\r\n");

    uint32_t passed = 0;
    uint32_t total  = 8;

    // ------------------------------------------------------------------------
    // TEST 1: HMB 2.0 Boot Mount (C:\pagefile.hmb), GlobalMemoryStatusEx & PFN DB
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaHmbMmTelemetry t0{};
        micant::abi::MicaMemoryStatusEx ms{};
        ms.dwLength = sizeof(ms);
        bool okTel = (QueryHmbMmTelemetryMica(&t0) != 0);
        bool okMs  = (GlobalMemoryStatusEx(&ms) != 0);

        bool pass = okTel && okMs &&
                    t0.hmbMagic == 0x4D454D4E45564148ULL &&
                    t0.hmbVersion == 0x00020000u &&
                    t0.hmbMounted == 1u &&
                    t0.hmbBaseLba > 2048ULL &&
                    t0.hmbTotalSlots == 511ULL &&
                    t0.hmbActiveSlots == 0ULL &&
                    ms.ullTotalPhys >= (200ULL * 1024ULL * 1024ULL) &&
                    ms.ullTotalPageFile == (ms.ullTotalPhys + t0.hmbTotalSlots * 4096ULL) &&
                    t0.kpoolTotalSlots == 672ULL;

        printStr(hOut, pass ? "[PASS] " : "[FAIL] ");
        printStr(hOut, "Test 1 (HMB 2.0 Boot Mount + GlobalMemoryStatusEx): Transport=");
        printStr(hOut, t0.hmbTransport);
        printStr(hOut, " LBA="); printU64(hOut, t0.hmbBaseLba);
        printStr(hOut, " Slots="); printU64(hOut, t0.hmbTotalSlots);
        printStr(hOut, " PhysMB="); printU64(hOut, ms.ullTotalPhys / (1024ULL * 1024ULL));
        printStr(hOut, " Load="); printU64(hOut, ms.dwMemoryLoad);
        printStr(hOut, "%\r\n");
        if (pass) passed++;
    }

    // ------------------------------------------------------------------------
    // TEST 2: HMB Tier 1a Zero-Page & Tier 1b Uniform-64 Pattern Dedup + #PF
    // ------------------------------------------------------------------------
    {
        constexpr size_t kZeroPages = 8;
        constexpr size_t kPatPages  = 8;
        constexpr size_t kPages     = kZeroPages + kPatPages;
        constexpr uint64_t kPattern = 0xCAFEBABE1337C0DEULL;

        auto* buf = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, kPages * 4096, micant::abi::MICA_MEM_COMMIT | micant::abi::MICA_MEM_RESERVE, micant::abi::MICA_PAGE_READWRITE)
        );
        bool pass = false;
        uint32_t trimmed = 0;
        micant::abi::MicaHmbMmTelemetry tBefore{}, tTrim{}, tAfter{};
        if (buf) {
            // Pages 0..7 remain all-zero; pages 8..15 filled with uniform 64-bit quadword!
            auto* patBase = reinterpret_cast<uint64_t*>(buf + kZeroPages * 4096);
            for (size_t i = 0; i < (kPatPages * 4096) / 8; ++i) patBase[i] = kPattern;

            QueryHmbMmTelemetryMica(&tBefore);
            bool trimOk = (EmptyWorkingSetMica(GetCurrentProcess(), &trimmed) != 0);
            QueryHmbMmTelemetryMica(&tTrim);

            // Read back ALL 16 pages -> triggers transparent hardware #PF PTE_TRANSITION!
            bool dataOk = true;
            const auto* z64 = reinterpret_cast<const uint64_t*>(buf);
            for (size_t i = 0; i < (kZeroPages * 4096) / 8; ++i) {
                if (z64[i] != 0ULL) { dataOk = false; break; }
            }
            const auto* p64 = reinterpret_cast<const uint64_t*>(buf + kZeroPages * 4096);
            for (size_t i = 0; i < (kPatPages * 4096) / 8 && dataOk; ++i) {
                if (p64[i] != kPattern) { dataOk = false; break; }
            }
            QueryHmbMmTelemetryMica(&tAfter);
            VirtualFree(buf, 0, micant::abi::MICA_MEM_RELEASE);

            pass = trimOk && dataOk &&
                   trimmed >= kPages &&
                   tTrim.pfnFreePages >= tBefore.pfnFreePages + kPages &&
                   tTrim.hmbZeroDedupHits >= tBefore.hmbZeroDedupHits + kZeroPages &&
                   tTrim.hmbPatternDedupHits >= tBefore.hmbPatternDedupHits + kPatPages &&
                   tTrim.hmbSectorsWritten == tBefore.hmbSectorsWritten && // ZERO disk I/O!
                   tAfter.mmTransitionFaults >= tTrim.mmTransitionFaults + kPages &&
                   tAfter.hmbActiveSlots == 0ULL;
        }
        printStr(hOut, pass ? "[PASS] " : "[FAIL] ");
        printStr(hOut, "Test 2 (HMB Tier 1a/1b Zero & Pattern64 Dedup): Trimmed="); printU64(hOut, trimmed);
        printStr(hOut, " ZeroHits="); printU64(hOut, tTrim.hmbZeroDedupHits - tBefore.hmbZeroDedupHits);
        printStr(hOut, " PatHits="); printU64(hOut, tTrim.hmbPatternDedupHits - tBefore.hmbPatternDedupHits);
        printStr(hOut, " DiskW="); printU64(hOut, tTrim.hmbSectorsWritten - tBefore.hmbSectorsWritten);
        printStr(hOut, " FaultIns="); printU64(hOut, tAfter.mmTransitionFaults - tTrim.mmTransitionFaults);
        printStr(hOut, "\r\n");
        if (pass) passed++;
    }

    // ------------------------------------------------------------------------
    // TEST 3: HMB Tier 2 In-RAM Hybrid Z-Swap + Per-Page VirtualProtect Preserve
    // ------------------------------------------------------------------------
    {
        constexpr size_t kPages = 8;
        auto* buf = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, kPages * 4096, micant::abi::MICA_MEM_COMMIT | micant::abi::MICA_MEM_RESERVE, micant::abi::MICA_PAGE_READWRITE)
        );
        bool pass = false;
        uint32_t trimmed = 0;
        micant::abi::MicaHmbMmTelemetry tBefore{}, tTrim{}, tAfter{};
        uint32_t protAfterSwap = 0;
        if (buf) {
            // Pages 0..3: Sparse structured data (Codec 0x01 Sparse-U64)
            for (size_t p = 0; p < 4; ++p) {
                auto* q = reinterpret_cast<uint64_t*>(buf + p * 4096);
                for (size_t k = 0; k < 24; ++k) {
                    q[k * 19] = 0x5A57415000000000ULL | (p << 16) | k;
                }
            }
            // Pages 4..7: Banded non-zero runs (Codec 0x02 RLE-U64!)
            for (size_t p = 4; p < 8; ++p) {
                auto* q = reinterpret_cast<uint64_t*>(buf + p * 4096);
                for (size_t band = 0; band < 8; ++band) {
                    uint64_t v = 0x524C453634000000ULL | (p << 8) | band;
                    for (size_t k = 0; k < 64; ++k) q[band * 64 + k] = v;
                }
            }
            uint64_t expectedHash = fnv1a64(buf, kPages * 4096);

            // Change Page 0 to PAGE_READONLY before swap-out -> must survive Transition PTE!
            uint32_t oldProt = 0;
            bool protOk = (VirtualProtect(buf, 4096, micant::abi::MICA_PAGE_READONLY, &oldProt) != 0);

            QueryHmbMmTelemetryMica(&tBefore);
            bool trimOk = (EmptyWorkingSetMica(GetCurrentProcess(), &trimmed) != 0);
            QueryHmbMmTelemetryMica(&tTrim);

            // Read all 8 pages back via transparent #PF (Page 0 read-only!)
            uint64_t actualHash = fnv1a64(buf, kPages * 4096);
            QueryHmbMmTelemetryMica(&tAfter);

            micant::abi::MicaMemoryBasicInfo mbi{};
            size_t qSz = VirtualQuery(buf, &mbi, sizeof(mbi));
            protAfterSwap = mbi.protect;

            VirtualFree(buf, 0, micant::abi::MICA_MEM_RELEASE);

            pass = protOk && trimOk && qSz == sizeof(mbi) &&
                   actualHash == expectedHash &&
                   protAfterSwap == micant::abi::MICA_PAGE_READONLY &&
                   tTrim.hmbZSwapActiveSlots >= kPages &&
                   tTrim.hmbSectorsWritten == tBefore.hmbSectorsWritten && // ZERO disk I/O!
                   tAfter.hmbZSwapHits >= tTrim.hmbZSwapHits + kPages &&
                   tAfter.hmbZSwapActiveSlots == 0ULL &&
                   tAfter.hmbBytesSaved > tBefore.hmbBytesSaved;
        }
        printStr(hOut, pass ? "[PASS] " : "[FAIL] ");
        printStr(hOut, "Test 3 (HMB Tier 2 Hybrid Z-Swap + Prot Preserve): ZHits=");
        printU64(hOut, tAfter.hmbZSwapHits - tTrim.hmbZSwapHits);
        printStr(hOut, " SavedKB="); printU64(hOut, (tAfter.hmbBytesSaved - tBefore.hmbBytesSaved) / 1024ULL);
        printStr(hOut, " Prot0="); printHex64(hOut, protAfterSwap);
        printStr(hOut, " DiskW="); printU64(hOut, tTrim.hmbSectorsWritten - tBefore.hmbSectorsWritten);
        printStr(hOut, "\r\n");
        if (pass) passed++;
    }

    // ------------------------------------------------------------------------
    // TEST 4: HMB Tier 3 Real PCIe NVMe 1.4 DMA (C:\pagefile.hmb) + MEM_RESET
    // ------------------------------------------------------------------------
    {
        constexpr size_t kPages = 8;
        auto* buf = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, kPages * 4096, micant::abi::MICA_MEM_COMMIT | micant::abi::MICA_MEM_RESERVE, micant::abi::MICA_PAGE_READWRITE)
        );
        bool pass = false;
        uint32_t trimmed = 0;
        micant::abi::MicaHmbMmTelemetry tBefore{}, tTrim{}, tAfter{}, tReset{};
        if (buf) {
            // Fill every byte with ChaCha20 CSPRNG high-entropy incompressible data!
            bool randOk = true;
            for (size_t p = 0; p < kPages; ++p) {
                if (!GenRandomMica(buf + p * 4096, 4096)) { randOk = false; break; }
            }
            uint64_t expectedHash = fnv1a64(buf, kPages * 4096);

            QueryHmbMmTelemetryMica(&tBefore);
            bool trimOk = (EmptyWorkingSetMica(GetCurrentProcess(), &trimmed) != 0);
            QueryHmbMmTelemetryMica(&tTrim);

            // Read all 8 pages -> REAL PCIe NVMe 1.4 DMA swap-in from C:\pagefile.hmb!
            uint64_t actualHash = fnv1a64(buf, kPages * 4096);
            QueryHmbMmTelemetryMica(&tAfter);

            // Also verify VirtualAlloc(MEM_RESET) discards 2 pages cleanly!
            void* resetPtr = VirtualAlloc(buf, 2 * 4096, micant::abi::MICA_MEM_RESET, micant::abi::MICA_PAGE_READWRITE);
            QueryHmbMmTelemetryMica(&tReset);
            // Touching a MEM_RESET page cleanly demand-zeroes it without fault/crash
            volatile uint64_t zeroCheck = *reinterpret_cast<const volatile uint64_t*>(buf);

            VirtualFree(buf, 0, micant::abi::MICA_MEM_RELEASE);

            pass = randOk && trimOk && (actualHash == expectedHash) &&
                   (resetPtr == buf) && (zeroCheck == 0ULL) &&
                   tTrim.hmbDiskSwapOuts >= tBefore.hmbDiskSwapOuts + kPages &&
                   tTrim.hmbSectorsWritten >= tBefore.hmbSectorsWritten + (kPages * 8ULL) &&
                   tTrim.pfnFreePages >= tBefore.pfnFreePages + kPages &&
                   tAfter.hmbDiskSwapIns >= tTrim.hmbDiskSwapIns + kPages &&
                   tAfter.hmbSectorsRead >= tTrim.hmbSectorsRead + (kPages * 8ULL) &&
                   tAfter.hmbActiveSlots == 0ULL &&
                   tReset.mmResetPagesDiscarded >= tAfter.mmResetPagesDiscarded + 2ULL &&
                   tReset.pfnFreePages >= tAfter.pfnFreePages + 2ULL;
        }
        printStr(hOut, pass ? "[PASS] " : "[FAIL] ");
        printStr(hOut, "Test 4 (HMB Tier 3 NVMe DMA pagefile.hmb + MEM_RESET): SwapOut/In=");
        printU64(hOut, tTrim.hmbDiskSwapOuts - tBefore.hmbDiskSwapOuts);
        printStr(hOut, "/"); printU64(hOut, tAfter.hmbDiskSwapIns - tTrim.hmbDiskSwapIns);
        printStr(hOut, " SecW/R="); printU64(hOut, tTrim.hmbSectorsWritten - tBefore.hmbSectorsWritten);
        printStr(hOut, "/"); printU64(hOut, tAfter.hmbSectorsRead - tTrim.hmbSectorsRead);
        printStr(hOut, " Reset="); printU64(hOut, tReset.mmResetPagesDiscarded - tAfter.mmResetPagesDiscarded);
        printStr(hOut, "\r\n");
        if (pass) passed++;
    }

    // ------------------------------------------------------------------------
    // TEST 5: VirtualLock / VirtualUnlock Immunity + FlushViewOfFile Dirty Flush
    // ------------------------------------------------------------------------
    {
        constexpr size_t kPages = 4;
        auto* buf = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, kPages * 4096, micant::abi::MICA_MEM_COMMIT | micant::abi::MICA_MEM_RESERVE, micant::abi::MICA_PAGE_READWRITE)
        );
        bool pass = false;
        uint32_t trimLocked = 999, trimUnlocked = 0;
        micant::abi::MicaHmbMmTelemetry t0{}, tLocked{}, tAfterLockTrim{}, tFlushed{}, tUnlocked{}, tEnd{};
        if (buf) {
            for (size_t i = 0; i < kPages * 4096; i += 64) buf[i] = static_cast<uint8_t>(i ^ 0xA5);
            QueryHmbMmTelemetryMica(&t0);

            bool lockOk = (VirtualLock(buf, kPages * 4096) != 0);
            QueryHmbMmTelemetryMica(&tLocked);

            // EmptyWorkingSet MUST NOT trim locked pages!
            bool t1Ok = (EmptyWorkingSetMica(GetCurrentProcess(), &trimLocked) != 0);
            // Access locked pages -> 0 transition faults!
            volatile uint8_t sum = 0;
            for (size_t p = 0; p < kPages; ++p) sum = static_cast<uint8_t>(sum + buf[p * 4096]);
            (void)sum;
            QueryHmbMmTelemetryMica(&tAfterLockTrim);

            // FlushViewOfFile clears hardware dirty bits & accounts flushed pages
            bool flushOk = (FlushViewOfFile(buf, kPages * 4096) != 0);
            QueryHmbMmTelemetryMica(&tFlushed);

            // Unlock -> now EmptyWorkingSet MUST trim all 4 pages cleanly into HMB!
            bool unlockOk = (VirtualUnlock(buf, kPages * 4096) != 0);
            QueryHmbMmTelemetryMica(&tUnlocked);
            bool t2Ok = (EmptyWorkingSetMica(GetCurrentProcess(), &trimUnlocked) != 0);

            // VirtualFree on swapped-out HMB pages MUST reclaim all 4 HMB slots!
            VirtualFree(buf, 0, micant::abi::MICA_MEM_RELEASE);
            QueryHmbMmTelemetryMica(&tEnd);

            pass = lockOk && t1Ok && flushOk && unlockOk && t2Ok &&
                   tLocked.pfnLockedPages == t0.pfnLockedPages + kPages &&
                   trimLocked == 0u &&
                   tAfterLockTrim.mmTransitionFaults == tLocked.mmTransitionFaults &&
                   tFlushed.mmFlushedSectionPages >= tAfterLockTrim.mmFlushedSectionPages + kPages &&
                   tUnlocked.pfnLockedPages == t0.pfnLockedPages &&
                   trimUnlocked >= kPages &&
                   tEnd.hmbActiveSlots == 0ULL;
        }
        printStr(hOut, pass ? "[PASS] " : "[FAIL] ");
        printStr(hOut, "Test 5 (VirtualLock Immunity + FlushViewOfFile): LockedPeak=");
        printU64(hOut, tLocked.pfnLockedPages);
        printStr(hOut, " TrimLocked="); printU64(hOut, trimLocked);
        printStr(hOut, " TrimUnlocked="); printU64(hOut, trimUnlocked);
        printStr(hOut, " Flushed="); printU64(hOut, tFlushed.mmFlushedSectionPages - tAfterLockTrim.mmFlushedSectionPages);
        printStr(hOut, "\r\n");
        if (pass) passed++;
    }

    // ------------------------------------------------------------------------
    // TEST 6: True Hardware 2 MiB Large Pages (MEM_LARGE_PAGES -> PDE.PS == 1)
    // ------------------------------------------------------------------------
    {
        constexpr size_t k2Mb = 2ULL * 1024ULL * 1024ULL;
        micant::abi::MicaHmbMmTelemetry tBefore{}, tMapped{}, tFreed{};
        QueryHmbMmTelemetryMica(&tBefore);

        auto* big = static_cast<uint64_t*>(
            VirtualAlloc(
                nullptr, k2Mb,
                micant::abi::MICA_MEM_COMMIT | micant::abi::MICA_MEM_RESERVE | micant::abi::MICA_MEM_LARGE_PAGES,
                micant::abi::MICA_PAGE_READWRITE
            )
        );
        QueryHmbMmTelemetryMica(&tMapped);

        bool rwOk = false;
        uint64_t bigVa = reinterpret_cast<uint64_t>(big);
        if (big && (bigVa & 0x1FFFFFULL) == 0ULL) {
            rwOk = true;
            // Touch every single 4 KiB page inside the single 2 MiB hardware PDE.PS=1 mapping!
            for (size_t p = 0; p < 512; ++p) {
                size_t idx = (p * 4096) / sizeof(uint64_t);
                big[idx] = 0x324D424C00000000ULL ^ (static_cast<uint64_t>(p) * 0x9E3779B97F4A7C15ULL);
            }
            for (size_t p = 0; p < 512; ++p) {
                size_t idx = (p * 4096) / sizeof(uint64_t);
                uint64_t exp = 0x324D424C00000000ULL ^ (static_cast<uint64_t>(p) * 0x9E3779B97F4A7C15ULL);
                if (big[idx] != exp) { rwOk = false; break; }
            }
        }
        bool freeOk = (big != nullptr) && (VirtualFree(big, 0, micant::abi::MICA_MEM_RELEASE) != 0);
        QueryHmbMmTelemetryMica(&tFreed);

        bool pass = (big != nullptr) && ((bigVa & 0x1FFFFFULL) == 0ULL) && rwOk && freeOk &&
                    tMapped.pfnLargePages2Mb == tBefore.pfnLargePages2Mb + 1ULL &&
                    tBefore.pfnFreePages >= tMapped.pfnFreePages + 512ULL &&
                    tFreed.pfnLargePages2Mb == tBefore.pfnLargePages2Mb &&
                    tFreed.pfnFreePages >= tBefore.pfnFreePages;

        printStr(hOut, pass ? "[PASS] " : "[FAIL] ");
        printStr(hOut, "Test 6 (Hardware 2 MiB Large Page PDE.PS=1): VA="); printHex64(hOut, bigVa);
        printStr(hOut, " LargeCnt="); printU64(hOut, tMapped.pfnLargePages2Mb);
        printStr(hOut, "->"); printU64(hOut, tFreed.pfnLargePages2Mb);
        printStr(hOut, " ReclaimedPFNs="); printU64(hOut, tFreed.pfnFreePages - tMapped.pfnFreePages);
        printStr(hOut, "\r\n");
        if (pass) passed++;
    }

    // ------------------------------------------------------------------------
    // TEST 7: Multi-Core SMP AP Core 2 HMB Transition #PF + Zero-Leak Exit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaHmbMmTelemetry tBefore{}, tAfter{};
        QueryHmbMmTelemetryMica(&tBefore);

        wchar_t childCmd[] = L"win32_mm_hmb_full_test.exe /ap-hmb-child";
        ProcessInformation pi{};
        bool spawned = (CreateProcessW(
            SELF_EXE, childCmd, nullptr, nullptr, 0,
            micant::abi::MICA_CREATE_SMP_PARALLEL, nullptr, nullptr, nullptr, &pi
        ) != 0);

        uint32_t exitCode = 999u;
        if (spawned) {
            WaitForSingleObject(pi.hProcess, 15000u);
            GetExitCodeProcess(pi.hProcess, &exitCode);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        QueryHmbMmTelemetryMica(&tAfter);

        bool pass = spawned && exitCode == 0u &&
                    tAfter.mmApTransitionFaults >= tBefore.mmApTransitionFaults + 4ULL &&
                    tAfter.hmbActiveSlots == 0ULL &&
                    tAfter.hmbZSwapActiveSlots == 0ULL;

        printStr(hOut, pass ? "[PASS] " : "[FAIL] ");
        printStr(hOut, "Test 7 (AP Core 2 Live HMB #PF + Zero-Leak Teardown): Exit="); printU64(hOut, exitCode);
        printStr(hOut, " ApHmbFaults="); printU64(hOut, tAfter.mmApTransitionFaults - tBefore.mmApTransitionFaults);
        printStr(hOut, " ActiveSlotsAfter="); printU64(hOut, tAfter.hmbActiveSlots);
        printStr(hOut, " ZSwapAfter="); printU64(hOut, tAfter.hmbZSwapActiveSlots);
        printStr(hOut, "\r\n");
        if (pass) passed++;
    }

    // ------------------------------------------------------------------------
    // TEST 8: Ring-0 .sys HMB Kernel Pool (ExAllocatePool2/ExFreePool Reclaim)
    //         + MmAllocateContiguousMemory + MmProbeAndLockPages (\Device\MicaDiag)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaMmHmbAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        copyAscii(req.deviceName, "\\Device\\MicaDiag", sizeof(req.deviceName));
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_MM_HMB_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioOk = DeviceIoControlMica(&req);
        bool pass = (ioOk != 0) &&
                    rep.magic == 0x484D4238u &&
                    rep.poolReclaimOk == 1u &&
                    rep.poolSlotReused == 1u &&
                    rep.poolActivePeak > rep.poolActiveBefore &&
                    rep.poolActiveAfter == rep.poolActiveBefore &&
                    rep.contigVerifyOk == 1u &&
                    rep.contigPhysAddr != 0ULL &&
                    rep.probeLockOk == 1u &&
                    rep.lockedPeak >= rep.lockedBefore + 4u &&
                    rep.lockedAfter == rep.lockedBefore;

        printStr(hOut, pass ? "[PASS] " : "[FAIL] ");
        printStr(hOut, "Test 8 (Ring-0 .sys HMB Pool + MmContig + MmProbeLock): Pool=");
        printU64(hOut, rep.poolActiveBefore); printStr(hOut, "->");
        printU64(hOut, rep.poolActivePeak); printStr(hOut, "->");
        printU64(hOut, rep.poolActiveAfter);
        printStr(hOut, " Reused="); printU64(hOut, rep.poolSlotReused);
        printStr(hOut, " ContigPA="); printHex64(hOut, rep.contigPhysAddr);
        printStr(hOut, " Lock="); printU64(hOut, rep.lockedBefore);
        printStr(hOut, "->"); printU64(hOut, rep.lockedPeak);
        printStr(hOut, "->"); printU64(hOut, rep.lockedAfter);
        printStr(hOut, "\r\n");
        if (pass) passed++;
    }

    printStr(hOut, "========================================================================\r\n");
    printStr(hOut, "  MM_HMB_FULL_RESULT=");
    printU64(hOut, passed);
    printStr(hOut, "/");
    printU64(hOut, total);
    printStr(hOut, (passed == total) ? " [ALL 8/8 HMB 2.0 + NT MM/VMM HARDWARE TESTS PASSED]\r\n" : " [SOME TESTS FAILED]\r\n");
    printStr(hOut, "========================================================================\r\n");

    ExitProcess((passed == total) ? 0u : 1u);
}
