/**
 * @file win32_mm_sched_scale_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Production-Scale HMB 2.0 Mm/VMM +
 *        Scheduler/SMP Hardware Verification Suite (Milestone 51).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Dynamic Multi-Segment PFN Database + Real 2-Node ACPI 6.x SRAT NUMA
 *           (GetNumaHighestNodeNumber, GetNumaNodeProcessorMaskEx, GetNumaProcessorNodeEx,
 *            VirtualAllocExMica Node 0 vs Node 1 physical range proof, VirtualAllocExNuma).
 *   Test 2: Hardware 1 GiB Huge Pages (CPUID Page1GB, PDPTE.PS == 1, MICA_MEM_HUGE_1GB,
 *           full 1 GiB cross-offset write/readback & 0-leak VirtualFree reclamation).
 *   Test 3: Authentic NT Page State Lists (Zeroed / Free / Standby / Modified) +
 *           0-I/O Soft-Fault Reclaim from Modified List + MiModifiedPageWriter -> HMB 2.0
 *           & Standby List + MiZeroPageThread + 0-I/O Soft-Fault Reclaim from Standby List.
 *   Test 4: Authentic NT Processor Groups (GetActiveProcessorGroupCount,
 *           GetMaximumProcessorGroupCount, GetActiveProcessorCount, GetCurrentProcessorNumberEx,
 *           SetThreadGroupAffinity across AP Core 2 -> Core 3, GetProcessGroupAffinity).
 *   Test 5: Windows 10/11 CPU Sets (GetSystemCpuSetInformation SRAT-mapped 0x100..0x103,
 *           SetProcessDefaultCpuSets -> Core 3, SetThreadSelectedCpuSets override -> Core 1,
 *           thread-set clear fallback -> Core 3).
 *   Test 6: NT Job Object CPU Rate Control Hard-Cap (JobObjectCpuRateControlInformation=15,
 *           25% hard cap on AP Core 2 vs 100% uncapped peer on AP Core 3 over 460 ms ->
 *           verifies real 200 ms rolling window throttles & measurable throughput cap).
 *   Test 7: Ring-0 .sys 70-Export WDK Production-Scale Audit (\Device\MicaDiag IOCTL 0x22005C:
 *           32 KiB Big-Pool + 36x4 KiB Dynamic PFN Slab Expansion/Reclaim + 8 new WDK exports).
 *   Test 8: Zero-Leak Production-Scale Telemetry Audit (MS51 + HMB 2.0 + Job/Ob invariants).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/job_apc.hpp"
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/sched_smp.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static inline void* invalidHandleVal() noexcept {
    return reinterpret_cast<void*>(static_cast<uintptr_t>(-1));
}
static constexpr uint32_t MEM_COMMIT_FL           = 0x00001000u;
static constexpr uint32_t MEM_RESERVE_FL          = 0x00002000u;
static constexpr uint32_t MEM_RELEASE_FL          = 0x00008000u;
static constexpr uint32_t PAGE_READWRITE_FL       = 0x04u;
static constexpr uint32_t FILE_MAP_ALL_ACCESS_FL  = 0x000F001Fu;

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
__declspec(dllimport) void*       GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     SwitchToThread() noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) int32_t     SetProcessAffinityMask(void* hProcess, uint64_t dwMask) noexcept;
__declspec(dllimport) void*       VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t     VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) void*       CreateFileMappingW(void* hFile, void* lpAttrs, uint32_t flProtect, uint32_t dwMaxHigh, uint32_t dwMaxLow, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenFileMappingW(uint32_t dwDesiredAccess, int32_t bInherit, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       MapViewOfFile(void* hMap, uint32_t dwDesiredAccess, uint32_t dwOffHigh, uint32_t dwOffLow, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t     UnmapViewOfFile(const void* lpBase) noexcept;
__declspec(dllimport) void*       CreateJobObjectW(void* lpJobAttributes, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     AssignProcessToJobObject(void* hJob, void* hProcess) noexcept;
__declspec(dllimport) int32_t     SetInformationJobObject(void* hJob, uint32_t jobInfoClass, const void* lpJobInfo, uint32_t cbJobInfoLength) noexcept;
__declspec(dllimport) int32_t     QueryInformationJobObject(void* hJob, uint32_t jobInfoClass, void* lpJobInfo, uint32_t cbJobInfoLength, uint32_t* lpReturnLength) noexcept;
__declspec(dllimport) int32_t     QueryHmbMmTelemetryMica(micant::abi::MicaHmbMmTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     QueryJobApcTelemetryMica(micant::abi::MicaJobApcTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;

// Milestone 51 Win32 APIs (all 0-syscall via kernel32 -> ntdll)
__declspec(dllimport) int32_t     VirtualAllocExMica(micant::abi::MicaAllocVmExReq* req) noexcept;
__declspec(dllimport) void*       VirtualAllocExNuma(void* hProcess, void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect, uint32_t nndPreferred) noexcept;
__declspec(dllimport) int32_t     QueryNumaTopologyMica(micant::abi::MicaNumaTopologyInfo* outInfo) noexcept;
__declspec(dllimport) int32_t     GetNumaHighestNodeNumber(uint32_t* highestNodeNumber) noexcept;
__declspec(dllimport) int32_t     GetNumaNodeProcessorMaskEx(uint16_t node, micant::abi::MicaGroupAffinity* processorMask) noexcept;
__declspec(dllimport) int32_t     GetNumaProcessorNodeEx(const micant::abi::MicaProcessorNumber* processor, uint16_t* nodeNumber) noexcept;
__declspec(dllimport) int32_t     EmptyWorkingSetToModifiedMica(void* hProcess, uint32_t* outPagesTrimmed) noexcept;
__declspec(dllimport) int32_t     FlushModifiedPagesMica(micant::abi::MicaFlushModifiedReq* req) noexcept;
__declspec(dllimport) int32_t     QueryMmSchedScaleTelemetryMica(micant::abi::MicaMmSchedScaleTelemetry* outTel) noexcept;
__declspec(dllimport) uint16_t    GetActiveProcessorGroupCount() noexcept;
__declspec(dllimport) uint16_t    GetMaximumProcessorGroupCount() noexcept;
__declspec(dllimport) uint32_t    GetActiveProcessorCount(uint16_t groupNumber) noexcept;
__declspec(dllimport) void        GetCurrentProcessorNumberEx(micant::abi::MicaProcessorNumber* procNumber) noexcept;
__declspec(dllimport) int32_t     SetThreadGroupAffinity(void* hThread, const micant::abi::MicaGroupAffinity* groupAffinity, micant::abi::MicaGroupAffinity* previousGroupAffinity) noexcept;
__declspec(dllimport) int32_t     GetProcessGroupAffinity(void* hProcess, uint16_t* groupCount, uint16_t* groupArray) noexcept;
__declspec(dllimport) int32_t     GetSystemCpuSetInformation(micant::abi::MicaCpuSetInfo* information, uint32_t bufferLength, uint32_t* returnedLength, void* process, uint32_t flags) noexcept;
__declspec(dllimport) int32_t     SetProcessDefaultCpuSets(void* hProcess, const uint32_t* cpuSetIds, uint32_t cpuSetIdCount) noexcept;
__declspec(dllimport) int32_t     SetThreadSelectedCpuSets(void* hThread, const uint32_t* cpuSetIds, uint32_t cpuSetIdCount) noexcept;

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

static constexpr const wchar_t* SELF_EXE      = L"C:\\Windows\\System32\\win32_mm_sched_scale_test.exe";
static constexpr const wchar_t* RATE_SHM_NAME = L"MicaM51RateShm";

struct RateShm {
    volatile uint32_t goFlag;
    volatile uint32_t stopFlag;
    volatile uint32_t cappedReady;
    volatile uint32_t uncappedReady;
    volatile uint32_t cappedCore;
    volatile uint32_t uncappedCore;
    volatile uint64_t cappedIters;
    volatile uint64_t uncappedIters;
};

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
    if (val == 0) {
        buf[pos++] = '0';
    } else {
        char rev[32];
        int r = 0;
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
    if (val == 0) {
        buf[pos++] = '0';
    } else {
        char rev[20];
        int r = 0;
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

bool spawnWorker(const wchar_t* args, ProcessInformation& pi) noexcept {
    wchar_t cmd[192]{};
    size_t pos = 0;
    for (size_t i = 0; SELF_EXE[i] && pos + 2 < 192; ++i) cmd[pos++] = SELF_EXE[i];
    cmd[pos++] = L' ';
    for (size_t i = 0; args[i] && pos + 1 < 192; ++i) cmd[pos++] = args[i];
    cmd[pos] = L'\0';
    return CreateProcessW(SELF_EXE, cmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi) != 0;
}

// ============================================================================
// Worker Child Modes (Executed on Physical AP Cores!)
// ============================================================================

uint32_t runGroupAffinityWorker() noexcept {
    micant::abi::MicaGroupAffinity ga2{};
    ga2.group = 0u;
    ga2.mask  = 0x4ULL; // Core 2
    micant::abi::MicaGroupAffinity prev1{};
    if (!SetThreadGroupAffinity(GetCurrentThread(), &ga2, &prev1)) return 101u;
    micant::abi::MicaProcessorNumber pn2{};
    GetCurrentProcessorNumberEx(&pn2);

    micant::abi::MicaGroupAffinity ga3{};
    ga3.group = 0u;
    ga3.mask  = 0x8ULL; // Core 3
    micant::abi::MicaGroupAffinity prev2{};
    if (!SetThreadGroupAffinity(GetCurrentThread(), &ga3, &prev2)) return 102u;
    micant::abi::MicaProcessorNumber pn3{};
    GetCurrentProcessorNumberEx(&pn3);

    uint16_t grpCnt = 4u;
    uint16_t grps[4]{};
    if (!GetProcessGroupAffinity(GetCurrentProcess(), &grpCnt, grps)) return 103u;

    bool ok = (pn2.group == 0u && pn2.number == 2u) &&
              (pn3.group == 0u && pn3.number == 3u) &&
              (prev2.group == 0u && prev2.mask == 0x4ULL) &&
              (grpCnt == 1u && grps[0] == 0u);
    return ok ? 0x5104u : (200u + static_cast<uint32_t>(pn2.number) * 10u + static_cast<uint32_t>(pn3.number));
}

uint32_t runCpuSetWorker() noexcept {
    // 1. Set Process Default CPU Set = Core 3 (ID 0x103)
    uint32_t idCore3 = 0x103u;
    if (!SetProcessDefaultCpuSets(GetCurrentProcess(), &idCore3, 1u)) return 111u;
    micant::abi::MicaProcessorNumber pn3{};
    GetCurrentProcessorNumberEx(&pn3);

    // 2. Override with Thread Selected CPU Set = Core 1 (ID 0x101)
    uint32_t idCore1 = 0x101u;
    if (!SetThreadSelectedCpuSets(GetCurrentThread(), &idCore1, 1u)) return 112u;
    micant::abi::MicaProcessorNumber pn1{};
    GetCurrentProcessorNumberEx(&pn1);

    // 3. Clear Thread Selected CPU Set -> must fall back to Process Default (Core 3!)
    if (!SetThreadSelectedCpuSets(GetCurrentThread(), nullptr, 0u)) return 113u;
    micant::abi::MicaProcessorNumber pnBack{};
    GetCurrentProcessorNumberEx(&pnBack);

    bool ok = (pn3.number == 3u && pn1.number == 1u && pnBack.number == 3u);
    return ok ? 0x5105u : (300u + static_cast<uint32_t>(pn3.number) * 16u + static_cast<uint32_t>(pn1.number) * 4u + static_cast<uint32_t>(pnBack.number));
}

uint32_t runRateWorker(bool isCapped) noexcept {
    void* hMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS_FL, 0, RATE_SHM_NAME);
    if (!hMap) return 121u;
    auto* shm = reinterpret_cast<RateShm*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS_FL, 0, 0, 4096));
    if (!shm) {
        CloseHandle(hMap);
        return 122u;
    }
    // Pin strictly to dedicated AP core AFTER MapViewOfFile (which runs on BSP):
    // Capped worker -> Core 2 (0x4); Uncapped worker -> Core 3 (0x8)
    SetProcessAffinityMask(GetCurrentProcess(), isCapped ? 0x4ULL : 0x8ULL);
    uint32_t myCore = GetCurrentProcessorNumber();
    if (isCapped) {
        __atomic_store_n(&shm->cappedCore, myCore, __ATOMIC_RELEASE);
        __atomic_store_n(&shm->cappedReady, 1u, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&shm->uncappedCore, myCore, __ATOMIC_RELEASE);
        __atomic_store_n(&shm->uncappedReady, 1u, __ATOMIC_RELEASE);
    }

    while (__atomic_load_n(&shm->goFlag, __ATOMIC_ACQUIRE) == 0u) {
        __asm__ __volatile__("pause" ::: "memory");
    }

    volatile uint64_t sink = 0x13579BDF2468ACE0ULL;
    while (__atomic_load_n(&shm->stopFlag, __ATOMIC_ACQUIRE) == 0u) {
        uint64_t acc = sink;
        for (uint32_t k = 0; k < 512u; ++k) {
            acc = (acc * 6364136223846793005ULL) + 1442695040888963407ULL;
        }
        sink = acc;
        if (isCapped) {
            __atomic_fetch_add(&shm->cappedIters, 1ULL, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&shm->uncappedIters, 1ULL, __ATOMIC_RELAXED);
        }
    }

    uint32_t finalCore = GetCurrentProcessorNumber();
    if (isCapped) __atomic_store_n(&shm->cappedCore, finalCore, __ATOMIC_RELEASE);
    else          __atomic_store_n(&shm->uncappedCore, finalCore, __ATOMIC_RELEASE);

    UnmapViewOfFile(shm);
    CloseHandle(hMap);
    return 0x5106u;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    const char* cmdLine = GetCommandLineA();
    if (containsStr(cmdLine, "/grp-worker"))   ExitProcess(runGroupAffinityWorker());
    if (containsStr(cmdLine, "/cpuset-worker")) ExitProcess(runCpuSetWorker());
    if (containsStr(cmdLine, "/rate-capped"))  ExitProcess(runRateWorker(true));
    if (containsStr(cmdLine, "/rate-uncapped")) ExitProcess(runRateWorker(false));

    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr(hOut, "=== MicaNT Milestone 51: HMB 2.0 Mm/VMM + Scheduler/SMP Production Scale (0-Syscall) ===\r\n");

    uint32_t passed = 0u;
    constexpr uint32_t TOTAL = 8u;

    // ------------------------------------------------------------------------
    // Test 1: Dynamic Multi-Segment PFN DB + Real 2-Node ACPI 6.x SRAT NUMA
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaMmSchedScaleTelemetry t0{};
        micant::abi::MicaNumaTopologyInfo topo{};
        uint32_t highestNode = 0u;
        micant::abi::MicaGroupAffinity m0{}, m1{};
        micant::abi::MicaProcessorNumber p0{0u, 0u, 0u}, p2{0u, 2u, 0u};
        uint16_t pn0 = 99u, pn2 = 99u;

        bool apiOk = QueryMmSchedScaleTelemetryMica(&t0) &&
                     QueryNumaTopologyMica(&topo) &&
                     GetNumaHighestNodeNumber(&highestNode) &&
                     GetNumaNodeProcessorMaskEx(0u, &m0) &&
                     GetNumaNodeProcessorMaskEx(1u, &m1) &&
                     GetNumaProcessorNodeEx(&p0, &pn0) &&
                     GetNumaProcessorNodeEx(&p2, &pn2);

        micant::abi::MicaAllocVmExReq reqN0{};
        reqN0.regionSize    = 16384ULL;
        reqN0.allocType     = MEM_COMMIT_FL | MEM_RESERVE_FL;
        reqN0.protect       = PAGE_READWRITE_FL;
        reqN0.preferredNode = 0u;
        bool alloc0Ok = VirtualAllocExMica(&reqN0) != 0 && reqN0.outBaseAddress != 0ULL;

        micant::abi::MicaAllocVmExReq reqN1{};
        reqN1.regionSize    = 16384ULL;
        reqN1.allocType     = MEM_COMMIT_FL | MEM_RESERVE_FL;
        reqN1.protect       = PAGE_READWRITE_FL;
        reqN1.preferredNode = 1u;
        bool alloc1Ok = VirtualAllocExMica(&reqN1) != 0 && reqN1.outBaseAddress != 0ULL;

        bool rwOk = false;
        if (alloc0Ok && alloc1Ok) {
            auto* b0 = reinterpret_cast<volatile uint64_t*>(reqN0.outBaseAddress);
            auto* b1 = reinterpret_cast<volatile uint64_t*>(reqN1.outBaseAddress);
            b0[0] = 0x51000000A5A50000ULL;
            b1[0] = 0x510100005A5A0001ULL;
            rwOk = (b0[0] == 0x51000000A5A50000ULL && b1[0] == 0x510100005A5A0001ULL);
        }
        if (alloc0Ok) VirtualFree(reinterpret_cast<void*>(reqN0.outBaseAddress), 0, MEM_RELEASE_FL);
        if (alloc1Ok) VirtualFree(reinterpret_cast<void*>(reqN1.outBaseAddress), 0, MEM_RELEASE_FL);

        void* numaPtr = VirtualAllocExNuma(GetCurrentProcess(), nullptr, 4096, MEM_COMMIT_FL | MEM_RESERVE_FL, PAGE_READWRITE_FL, 1u);
        bool numaApiOk = false;
        if (numaPtr) {
            auto* p = reinterpret_cast<volatile uint64_t*>(numaPtr);
            p[0] = 0x51A051A051A051A0ULL;
            numaApiOk = (p[0] == 0x51A051A051A051A0ULL);
            VirtualFree(numaPtr, 0, MEM_RELEASE_FL);
        }

        bool ok = apiOk &&
                  (t0.magic == 0x4D533531u) &&
                  (t0.pfnSegmentCount >= 4u) &&
                  (t0.pfnTotalPagesAllSegments > 100000ULL) &&
                  (t0.numaNodeCount >= 2u) &&
                  (highestNode == 1u) &&
                  (m0.mask == 0x3ULL) && (m1.mask == 0xCULL) &&
                  (pn0 == 0u) && (pn2 == 1u) &&
                  alloc0Ok && alloc1Ok && rwOk && numaApiOk &&
                  (reqN0.outNodeId == 0u) && (reqN0.outPhysAddr < 0x60000000ULL) &&
                  (reqN1.outNodeId == 1u) && (reqN1.outPhysAddr >= 0x60000000ULL);

        printStr(hOut, ok ? "[PASS] Test 1: Dynamic Multi-Seg PFN + 2-Node SRAT NUMA | Segs=" : "[FAIL] Test 1: Dynamic Multi-Seg PFN + 2-Node SRAT NUMA | Segs=");
        printU64(hOut, t0.pfnSegmentCount);
        printStr(hOut, " TotalPFNs=");
        printU64(hOut, t0.pfnTotalPagesAllSegments);
        printStr(hOut, " NUMA=");
        printU64(hOut, t0.numaNodeCount);
        printStr(hOut, " N0PA=");
        printHex64(hOut, reqN0.outPhysAddr);
        printStr(hOut, " N1PA=");
        printHex64(hOut, reqN1.outPhysAddr);
        printStr(hOut, "\r\n");
        if (ok) ++passed;
    }

    // ------------------------------------------------------------------------
    // Test 2: Hardware 1 GiB Huge Page (CPUID Page1GB, PDPTE.PS == 1)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaMmSchedScaleTelemetry tPre{}, tDuring{}, tPost{};
        QueryMmSchedScaleTelemetryMica(&tPre);

        micant::abi::MicaAllocVmExReq req1G{};
        req1G.regionSize    = 0x40000000ULL; // 1 GiB
        req1G.allocType     = MEM_COMMIT_FL | MEM_RESERVE_FL | micant::abi::MICA_MEM_HUGE_1GB;
        req1G.protect       = PAGE_READWRITE_FL;
        req1G.preferredNode = micant::abi::MICA_NUMA_NO_PREFERRED_NODE;

        bool allocOk = VirtualAllocExMica(&req1G) != 0 && req1G.outBaseAddress != 0ULL;
        bool strideOk = false;
        if (allocOk) {
            QueryMmSchedScaleTelemetryMica(&tDuring);
            auto* base = reinterpret_cast<volatile uint8_t*>(req1G.outBaseAddress);
            static constexpr uint64_t kOffsets[5] = {
                0ULL,
                256ULL * 1024ULL * 1024ULL,
                512ULL * 1024ULL * 1024ULL,
                768ULL * 1024ULL * 1024ULL,
                (1024ULL * 1024ULL * 1024ULL) - 8ULL
            };
            for (uint32_t i = 0; i < 5u; ++i) {
                *reinterpret_cast<volatile uint64_t*>(base + kOffsets[i]) = 0x16B0510000000000ULL ^ (static_cast<uint64_t>(i + 1u) * 0x0123456789ABCDEFULL);
            }
            strideOk = true;
            for (uint32_t i = 0; i < 5u; ++i) {
                uint64_t want = 0x16B0510000000000ULL ^ (static_cast<uint64_t>(i + 1u) * 0x0123456789ABCDEFULL);
                if (*reinterpret_cast<volatile uint64_t*>(base + kOffsets[i]) != want) {
                    strideOk = false;
                }
            }
            VirtualFree(reinterpret_cast<void*>(req1G.outBaseAddress), 0, MEM_RELEASE_FL);
        }
        QueryMmSchedScaleTelemetryMica(&tPost);

        bool ok = (tPre.cpuSupports1GbPages == 1u) &&
                  (tPre.hugePages1GbTotal >= 1u) &&
                  allocOk && strideOk &&
                  (req1G.outPageSizeShift == 30u) &&
                  ((req1G.outBaseAddress & 0x3FFFFFFFULL) == 0ULL) &&
                  ((req1G.outPhysAddr & 0x3FFFFFFFULL) == 0ULL) &&
                  (tDuring.hugePages1GbActive == 1u) &&
                  (tPost.hugePages1GbActive == 0u) &&
                  (tPost.hugePages1GbFreeCount > tPre.hugePages1GbFreeCount);

        printStr(hOut, ok ? "[PASS] Test 2: Hardware 1 GiB Huge Page (PDPTE.PS=1) | VA=" : "[FAIL] Test 2: Hardware 1 GiB Huge Page (PDPTE.PS=1) | VA=");
        printHex64(hOut, req1G.outBaseAddress);
        printStr(hOut, " PA=");
        printHex64(hOut, req1G.outPhysAddr);
        printStr(hOut, " Shift=");
        printU64(hOut, req1G.outPageSizeShift);
        printStr(hOut, " Active=");
        printU64(hOut, tDuring.hugePages1GbActive);
        printStr(hOut, "->");
        printU64(hOut, tPost.hugePages1GbActive);
        printStr(hOut, "\r\n");
        if (ok) ++passed;
    }

    // ------------------------------------------------------------------------
    // Test 3: NT Page State Lists + MiModifiedPageWriter + MiZeroPageThread +
    //         0-I/O Soft-Fault Reclaim (Modified & Standby)
    // ------------------------------------------------------------------------
    {
        // Populate Free List with 4 freshly freed dirty pages so MiZeroPageThread has real frames to scrub!
        void* scratch = VirtualAlloc(nullptr, 16384, MEM_COMMIT_FL | MEM_RESERVE_FL, PAGE_READWRITE_FL);
        if (scratch) {
            auto* sp = reinterpret_cast<volatile uint64_t*>(scratch);
            for (size_t pg = 0; pg < 4; ++pg) sp[pg * 512] = 0xDEADBEEFCAFE0000ULL + pg;
            VirtualFree(scratch, 0, MEM_RELEASE_FL);
        }

        void* buf = VirtualAlloc(nullptr, 16384, MEM_COMMIT_FL | MEM_RESERVE_FL, PAGE_READWRITE_FL);
        bool ok = false;
        uint32_t trimmed = 0u;
        micant::abi::MicaMmSchedScaleTelemetry tPre{}, tTrim{}, tMod{}, tFlushed{}, tStd{}, tEnd{};
        micant::abi::MicaFlushModifiedReq fReq{};

        if (buf) {
            auto* p = reinterpret_cast<volatile uint64_t*>(buf);
            for (uint64_t pg = 0; pg < 4; ++pg) {
                for (uint64_t w = 0; w < 512; ++w) {
                    p[pg * 512 + w] = (0x5103000000000000ULL | (pg << 32) | w) ^ (w * 0x9E3779B97F4A7C15ULL);
                }
            }
            QueryMmSchedScaleTelemetryMica(&tPre);

            // Step A: Trim into NT Modified Page List (0 disk I/O!)
            bool trimOk = EmptyWorkingSetToModifiedMica(GetCurrentProcess(), &trimmed) != 0;
            QueryMmSchedScaleTelemetryMica(&tTrim);

            // Step B: Touch Page 0 -> 0-I/O Soft-Fault Reclaim directly from Modified List!
            bool p0Match = true;
            for (uint64_t w = 0; w < 512; ++w) {
                uint64_t want = (0x5103000000000000ULL | (0ULL << 32) | w) ^ (w * 0x9E3779B97F4A7C15ULL);
                if (p[w] != want) p0Match = false;
            }
            QueryMmSchedScaleTelemetryMica(&tMod);

            // Step C: Run MiModifiedPageWriter (flush remaining 3 modified pages -> HMB 2.0 + Standby) + MiZeroPageThread!
            fReq.maxPagesToWrite = 0u;
            fReq.flags = micant::abi::MICA_FLUSH_MOD_RUN_WRITER | micant::abi::MICA_FLUSH_MOD_RUN_ZERO_THRD;
            bool flushOk = FlushModifiedPagesMica(&fReq) != 0;
            QueryMmSchedScaleTelemetryMica(&tFlushed);

            // Step D: Touch Page 1 -> 0-I/O Soft-Fault Reclaim directly from Standby List!
            bool p1Match = true;
            for (uint64_t w = 0; w < 512; ++w) {
                uint64_t want = (0x5103000000000000ULL | (1ULL << 32) | w) ^ (w * 0x9E3779B97F4A7C15ULL);
                if (p[512 + w] != want) p1Match = false;
            }
            QueryMmSchedScaleTelemetryMica(&tStd);

            // Step E: Release buffer while Pages 2 & 3 are STILL on Standby -> proves 0-leak unmap cleanup!
            VirtualFree(buf, 0, MEM_RELEASE_FL);
            QueryMmSchedScaleTelemetryMica(&tEnd);

            ok = trimOk && (trimmed >= 4u) && (tTrim.modifiedListCount >= 4u) &&
                 p0Match && (tMod.softFaultsFromModified > tPre.softFaultsFromModified) &&
                 flushOk && (fReq.outPagesWrittenToHmb >= 3u) && (fReq.outPagesMovedToStandby >= 3u) &&
                 (fReq.outPagesZeroed >= 1u) && (tFlushed.standbyListCount >= 3u) &&
                 p1Match && (tStd.softFaultsFromStandby > tPre.softFaultsFromStandby) &&
                 (tEnd.modifiedListCount == 0u) && (tEnd.standbyListCount == 0u);
        }

        printStr(hOut, ok ? "[PASS] Test 3: NT Page Lists + ModifiedWriter + ZeroThread | Trim=" : "[FAIL] Test 3: NT Page Lists + ModifiedWriter + ZeroThread | Trim=");
        printU64(hOut, trimmed);
        printStr(hOut, " SoftMod=");
        printU64(hOut, tMod.softFaultsFromModified - tPre.softFaultsFromModified);
        printStr(hOut, " Flushed=");
        printU64(hOut, fReq.outPagesWrittenToHmb);
        printStr(hOut, " SoftStd=");
        printU64(hOut, tStd.softFaultsFromStandby - tPre.softFaultsFromStandby);
        printStr(hOut, " Zeroed=");
        printU64(hOut, fReq.outPagesZeroed);
        printStr(hOut, "\r\n");
        if (ok) ++passed;
    }

    // ------------------------------------------------------------------------
    // Test 4: NT Processor Groups (KAFFINITY_EX / GROUP_AFFINITY / PROCESSOR_NUMBER)
    // ------------------------------------------------------------------------
    {
        uint16_t actGroups = GetActiveProcessorGroupCount();
        uint16_t maxGroups = GetMaximumProcessorGroupCount();
        uint32_t g0Procs   = GetActiveProcessorCount(0u);
        uint32_t allProcs  = GetActiveProcessorCount(micant::abi::MICA_ALL_PROCESSOR_GROUPS);
        micant::abi::MicaProcessorNumber selfPn{};
        GetCurrentProcessorNumberEx(&selfPn);
        uint16_t pGrpCnt = 4u;
        uint16_t pGrps[4]{};
        bool selfGrpOk = GetProcessGroupAffinity(GetCurrentProcess(), &pGrpCnt, pGrps) != 0;

        ProcessInformation pi{};
        uint32_t wExit = 0u;
        bool childOk = false;
        if (spawnWorker(L"/grp-worker", pi)) {
            WaitForSingleObject(pi.hProcess, 5000u);
            GetExitCodeProcess(pi.hProcess, &wExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            childOk = (wExit == 0x5104u);
        }

        bool ok = (actGroups == 1u) && (maxGroups >= 1u) &&
                  (g0Procs == 4u) && (allProcs == 4u) &&
                  (selfPn.group == 0u) && selfGrpOk && (pGrpCnt == 1u) && (pGrps[0] == 0u) &&
                  childOk;

        printStr(hOut, ok ? "[PASS] Test 4: NT Processor Groups + GroupAffinity Migration | Groups=" : "[FAIL] Test 4: NT Processor Groups + GroupAffinity Migration | Groups=");
        printU64(hOut, actGroups);
        printStr(hOut, " G0CPUs=");
        printU64(hOut, g0Procs);
        printStr(hOut, " AllCPUs=");
        printU64(hOut, allProcs);
        printStr(hOut, " WorkerExit=");
        printHex64(hOut, wExit);
        printStr(hOut, "\r\n");
        if (ok) ++passed;
    }

    // ------------------------------------------------------------------------
    // Test 5: Windows 10/11 CPU Sets (SRAT-Mapped + Process Default + Thread Override)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaCpuSetInfo sets[8]{};
        uint32_t retLen = 0u;
        bool qOk = GetSystemCpuSetInformation(sets, sizeof(sets), &retLen, GetCurrentProcess(), 0u) != 0;
        uint32_t cnt = retLen / static_cast<uint32_t>(sizeof(micant::abi::MicaCpuSetInfo));
        bool topoOk = qOk && (cnt == 4u) &&
                      (sets[0].id == 0x100u && sets[0].numaNodeIndex == 0u) &&
                      (sets[1].id == 0x101u && sets[1].numaNodeIndex == 0u) &&
                      (sets[2].id == 0x102u && sets[2].numaNodeIndex == 1u) &&
                      (sets[3].id == 0x103u && sets[3].numaNodeIndex == 1u);

        micant::abi::MicaMmSchedScaleTelemetry tPre{}, tPost{};
        QueryMmSchedScaleTelemetryMica(&tPre);

        ProcessInformation pi{};
        uint32_t wExit = 0u;
        bool childOk = false;
        if (spawnWorker(L"/cpuset-worker", pi)) {
            WaitForSingleObject(pi.hProcess, 5000u);
            GetExitCodeProcess(pi.hProcess, &wExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            childOk = (wExit == 0x5105u);
        }
        QueryMmSchedScaleTelemetryMica(&tPost);

        bool ok = topoOk && childOk && (tPost.cpuSetDispatches > tPre.cpuSetDispatches);

        printStr(hOut, ok ? "[PASS] Test 5: Windows 10/11 CPU Sets (0x100..0x103 SRAT) | Sets=" : "[FAIL] Test 5: Windows 10/11 CPU Sets (0x100..0x103 SRAT) | Sets=");
        printU64(hOut, cnt);
        printStr(hOut, " Dispatches=");
        printU64(hOut, tPost.cpuSetDispatches - tPre.cpuSetDispatches);
        printStr(hOut, " WorkerExit=");
        printHex64(hOut, wExit);
        printStr(hOut, "\r\n");
        if (ok) ++passed;
    }

    // ------------------------------------------------------------------------
    // Test 6: NT Job Object CPU Rate Hard-Cap (25% Cap on Core 2 vs 100% Core 3)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaMmSchedScaleTelemetry tPre{}, tPost{};
        QueryMmSchedScaleTelemetryMica(&tPre);

        void* hMap = CreateFileMappingW(invalidHandleVal(), nullptr, PAGE_READWRITE_FL, 0, 4096, RATE_SHM_NAME);
        auto* shm  = hMap ? reinterpret_cast<RateShm*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS_FL, 0, 0, 4096)) : nullptr;
        void* hJob = CreateJobObjectW(nullptr, L"MicaM51CpuRateJob");

        bool ok = false;
        uint64_t cappedIters = 0ULL, uncappedIters = 0ULL;
        uint32_t throttleCnt = 0u;
        uint32_t capCore = 99u, uncapCore = 99u;

        if (shm && hJob) {
            memset(shm, 0, sizeof(RateShm));
            micant::abi::MicaJobCpuRateControlInfo cr{};
            cr.controlFlags = micant::abi::MICA_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE |
                              micant::abi::MICA_JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            cr.cpuRate = 1500u; // 15.00% hard cap (3 ticks per 20-tick / 200 ms window)
            bool setRateOk = SetInformationJobObject(
                hJob, micant::abi::MICA_JobObjectCpuRateControlInformation, &cr, sizeof(cr)
            ) != 0;

            ProcessInformation piCap{}, piUncap{};
            bool spA = setRateOk && spawnWorker(L"/rate-capped", piCap);
            bool asgOk = spA && (AssignProcessToJobObject(hJob, piCap.hProcess) != 0);
            bool spB = asgOk && spawnWorker(L"/rate-uncapped", piUncap);

            if (spB) {
                for (uint32_t w = 0; w < 200u; ++w) {
                    if (__atomic_load_n(&shm->cappedReady, __ATOMIC_ACQUIRE) &&
                        __atomic_load_n(&shm->uncappedReady, __ATOMIC_ACQUIRE)) {
                        break;
                    }
                    Sleep(10u);
                }
                __atomic_store_n(&shm->goFlag, 1u, __ATOMIC_RELEASE);
                Sleep(620u); // > 3 full 200 ms rolling rate windows!
                __atomic_store_n(&shm->stopFlag, 1u, __ATOMIC_RELEASE);

                WaitForSingleObject(piCap.hProcess, 5000u);
                WaitForSingleObject(piUncap.hProcess, 5000u);

                cappedIters   = __atomic_load_n(&shm->cappedIters, __ATOMIC_ACQUIRE);
                uncappedIters = __atomic_load_n(&shm->uncappedIters, __ATOMIC_ACQUIRE);
                capCore       = __atomic_load_n(&shm->cappedCore, __ATOMIC_ACQUIRE);
                uncapCore     = __atomic_load_n(&shm->uncappedCore, __ATOMIC_ACQUIRE);
            }

            if (spA) { CloseHandle(piCap.hThread); CloseHandle(piCap.hProcess); }
            if (spB) { CloseHandle(piUncap.hThread); CloseHandle(piUncap.hProcess); }

            micant::abi::MicaJobCpuRateControlInfo qcr{};
            uint32_t retLen = 0u;
            bool qOk = QueryInformationJobObject(
                hJob, micant::abi::MICA_JobObjectCpuRateControlInformation, &qcr, sizeof(qcr), &retLen
            ) != 0;
            throttleCnt = qcr.outThrottleCount;

            QueryMmSchedScaleTelemetryMica(&tPost);

            ok = setRateOk && asgOk && spB && qOk &&
                 (capCore == 2u) && (uncapCore == 3u) &&
                 (throttleCnt >= 1u) &&
                 (tPost.jobCpuRateThrottles > tPre.jobCpuRateThrottles) &&
                 (cappedIters > 0ULL) && (uncappedIters > 0ULL) &&
                 (cappedIters * 2ULL < uncappedIters);
        }

        if (hJob) CloseHandle(hJob);
        if (shm)  UnmapViewOfFile(shm);
        if (hMap) CloseHandle(hMap);

        printStr(hOut, ok ? "[PASS] Test 6: Job Object 15% CPU Rate Hard-Cap | Throttles=" : "[FAIL] Test 6: Job Object 15% CPU Rate Hard-Cap | Throttles=");
        printU64(hOut, throttleCnt);
        printStr(hOut, " Capped(C");
        printU64(hOut, capCore);
        printStr(hOut, ")=");
        printU64(hOut, cappedIters);
        printStr(hOut, " Uncapped(C");
        printU64(hOut, uncapCore);
        printStr(hOut, ")=");
        printU64(hOut, uncappedIters);
        printStr(hOut, "\r\n");
        if (ok) ++passed;
    }

    // ------------------------------------------------------------------------
    // Test 7: Ring-0 .sys 70-Export WDK Audit (\Device\MicaDiag IOCTL 0x22005C)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaMmSchedScaleAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_MM_SCHED_SCALE_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        bool ioOk = DeviceIoControlMica(&req) != 0;
        bool ok = ioOk &&
                  (rep.magic == 0x4D533531u) &&
                  (rep.bigPoolAllocOk == 1u) && (rep.bigPoolBytesTested == 32768u) && (rep.bigPoolVerifyOk == 1u) &&
                  (rep.dynSlabExpandOk == 1u) && (rep.dynSlabPeakPages >= 4u) && (rep.dynSlabReclaimedOk == 1u) &&
                  (rep.activeGroupCount == 1u) && (rep.group0ProcCount == 4u) && (rep.allGroupProcCount == 4u) &&
                  (rep.group0AffinityMask == 0xFULL) &&
                  (rep.setGroupAffOk == 1u) && (rep.revertGroupAffOk == 1u) &&
                  (rep.exportsTested == 8u);

        printStr(hOut, ok ? "[PASS] Test 7: Ring-0 .sys 70-Export WDK Audit (BigPool+DynSlab+Groups) | PeakSlabs=" : "[FAIL] Test 7: Ring-0 .sys 70-Export WDK Audit (BigPool+DynSlab+Groups) | PeakSlabs=");
        printU64(hOut, rep.dynSlabPeakPages);
        printStr(hOut, " Reclaim=");
        printU64(hOut, rep.dynSlabReclaimedOk);
        printStr(hOut, " BigPool=");
        printU64(hOut, rep.bigPoolBytesTested);
        printStr(hOut, "B Exports=");
        printU64(hOut, rep.exportsTested);
        printStr(hOut, "\r\n");
        if (ok) ++passed;
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak Production-Scale Mm + Ke/SMP Telemetry Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaMmSchedScaleTelemetry ms{};
        micant::abi::MicaHmbMmTelemetry hmb{};
        micant::abi::MicaJobApcTelemetry job{};
        bool qOk = QueryMmSchedScaleTelemetryMica(&ms) &&
                   QueryHmbMmTelemetryMica(&hmb) &&
                   QueryJobApcTelemetryMica(&job);

        bool ok = qOk &&
                  (ms.magic == 0x4D533531u) &&
                  (ms.hugePages1GbActive == 0u) &&
                  (ms.modifiedListCount == 0u) &&
                  (ms.standbyListCount == 0u) &&
                  (ms.kpoolDynamicPagesActive == 0u) &&
                  (ms.kpoolBigPoolActive == 0u) &&
                  (ms.kpoolBigPoolBytesInUse == 0ULL) &&
                  (hmb.hmbActiveSlots == 0ULL) &&
                  (job.activeJobs == 0u) &&
                  (job.activeJobHandles == 0u);

        printStr(hOut, ok ? "[PASS] Test 8: Zero-Leak Scale Audit | 1GAct=" : "[FAIL] Test 8: Zero-Leak Scale Audit | 1GAct=");
        printU64(hOut, ms.hugePages1GbActive);
        printStr(hOut, " Mod=");
        printU64(hOut, ms.modifiedListCount);
        printStr(hOut, " Std=");
        printU64(hOut, ms.standbyListCount);
        printStr(hOut, " DynSlab=");
        printU64(hOut, ms.kpoolDynamicPagesActive);
        printStr(hOut, " BigPool=");
        printU64(hOut, ms.kpoolBigPoolActive);
        printStr(hOut, " Hmb=");
        printU64(hOut, hmb.hmbActiveSlots);
        printStr(hOut, "/");
        printU64(hOut, hmb.hmbTotalSlots);
        printStr(hOut, " Jobs=");
        printU64(hOut, job.activeJobs);
        printStr(hOut, "\r\n");
        if (ok) ++passed;
    }

    printStr(hOut, "=== MM/SCHED SCALE SUITE SUMMARY: ");
    printU64(hOut, passed);
    printStr(hOut, "/");
    printU64(hOut, TOTAL);
    printStr(hOut, " PASSED ===\r\n");
    flushLine(hOut);
    ExitProcess(passed == TOTAL ? 0u : 1u);
}
