/**
 * @file win32_mm_vmm_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Memory Manager (Mm) Hardware Suite (Milestone 34).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Cross-CR3 Hardware Copy-on-Write (FILE_MAP_COPY / PAGE_WRITECOPY -> PTE_COW #PF)
 *           across BOTH a named shared section (Global\MicaCoW34) AND a PAGE_READONLY
 *           NVMe NTFS file-backed section (C:\MicaNT\system.ini, CRC32=0x60186D8E).
 *   Test 2: Hardware One-Shot PAGE_GUARD (VirtualProtect PAGE_READWRITE|PAGE_GUARD ->
 *           STATUS_GUARD_PAGE_VIOLATION 0x80000001 via VEH -> exact instruction retry +
 *           one-shot strip verification).
 *   Test 3: Two-Phase MEM_RESERVE -> Lazy Demand-Zero MEM_COMMIT (PTE_DEMAND_ZERO #PF) ->
 *           Uncommitted Access Violation -> Per-Page VirtualQuery -> MEM_DECOMMIT ->
 *           Re-Commit Zero-Fill -> MEM_RELEASE.
 *   Test 4: Automatic Hardware Stack Guard Expansion below initial 64 KiB stack +
 *           Crash-Isolated Child STATUS_STACK_OVERFLOW (0xC00000FD) at stack limit.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/hal.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE        = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ             = 0x80000000u;
static constexpr uint32_t FILE_SHARE_READ          = 0x00000001u;
static constexpr uint32_t OPEN_EXISTING            = 3u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOverlapped) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       CreateFileW(
    const wchar_t* lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode,
    void* lpSecurityAttributes, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void* hTemplateFile
) noexcept;
__declspec(dllimport) void*       CreateFileMappingW(
    void* hFile, void* lpAttrs, uint32_t flProtect, uint32_t dwMaxHigh, uint32_t dwMaxLow, const wchar_t* lpName
) noexcept;
__declspec(dllimport) void*       OpenFileMappingW(uint32_t dwDesiredAccess, int32_t bInherit, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       MapViewOfFile(
    void* hMap, uint32_t dwDesiredAccess, uint32_t dwOffHigh, uint32_t dwOffLow, size_t dwBytes
) noexcept;
__declspec(dllimport) int32_t     UnmapViewOfFile(const void* lpBaseAddress) noexcept;
__declspec(dllimport) void*       VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t     VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) int32_t     VirtualProtect(void* lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t* lpflOldProtect) noexcept;
__declspec(dllimport) size_t      VirtualQuery(const void* lpAddress, void* lpBuffer, size_t dwLength) noexcept;
__declspec(dllimport) void*       AddVectoredExceptionHandler(uint32_t first, void* handler) noexcept;
__declspec(dllimport) uint32_t    RemoveVectoredExceptionHandler(void* handle) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* lpApplicationName, wchar_t* lpCommandLine, void* lpProcessAttributes,
    void* lpThreadAttributes, int32_t bInheritHandles, uint32_t dwCreationFlags,
    void* lpEnvironment, const wchar_t* lpCurrentDirectory, void* lpStartupInfo,
    ProcessInformation* lpProcessInformation
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;

} // extern "C"

namespace {

static constexpr uint64_t COW_SEED_P0 = 0x5A5A5A5A11112222ULL;
static constexpr uint64_t COW_SEED_P1 = 0xA5A5A5A533334444ULL;
static constexpr uint64_t COW_CHILD_MUT = 0xC0DEDEADCAFE3401ULL;

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static bool ContainsSubstr(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    size_t nlen = StrLen(needle);
    if (nlen == 0) return true;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] == needle[j]) ++j;
        if (j == nlen) return true;
    }
    return false;
}

static uint32_t ComputeCrc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

static void AppendStr(char* dst, size_t cap, const char* src) noexcept {
    size_t n = StrLen(dst);
    for (size_t i = 0; src && src[i] && n + 1 < cap; ++i) dst[n++] = src[i];
    if (n < cap) dst[n] = '\0';
}

static void AppendHex32(char* dst, size_t cap, uint32_t v) noexcept {
    const char hex[] = "0123456789ABCDEF";
    char s[11]; s[0] = '0'; s[1] = 'x';
    for (int i = 0; i < 8; ++i) s[2 + i] = hex[(v >> (28 - i * 4)) & 0xFu];
    s[10] = '\0';
    AppendStr(dst, cap, s);
}

static void PrintLine(void* hOut, const char* s) noexcept {
    char buf[240];
    size_t n = 0;
    while (s[n] && n + 3 < sizeof(buf)) { buf[n] = s[n]; ++n; }
    buf[n++] = '\r'; buf[n++] = '\n';
    uint32_t w = 0;
    WriteFile(hOut, buf, static_cast<uint32_t>(n), &w, nullptr);
}

// VEH state for PAGE_GUARD & Uncommitted MEM_RESERVE Access Violation tests
static volatile uint32_t g_vehLastCode   = 0;
static volatile uint64_t g_vehLastAddr   = 0;
static volatile uint32_t g_vehGuardHits  = 0;
static volatile uint32_t g_vehAvHits     = 0;
static volatile uint64_t g_vehSkipRip    = 0;

static int32_t MmVehHandler(micant::abi::MicaExceptionPointers* ep) noexcept {
    if (!ep || !ep->exceptionRecord || !ep->contextRecord) {
        return micant::abi::MICA_EXCEPTION_CONTINUE_SEARCH;
    }
    auto* rec = ep->exceptionRecord;
    auto* ctx = ep->contextRecord;
    g_vehLastCode = rec->exceptionCode;
    g_vehLastAddr = (rec->numberParameters >= 2) ? rec->exceptionInformation[1] : 0;

    if (rec->exceptionCode == micant::abi::MICA_STATUS_GUARD_PAGE_VIOLATION) {
        // Hardware already stripped one-shot PAGE_GUARD -> retry EXACT instruction!
        g_vehGuardHits = g_vehGuardHits + 1u;
        return micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION;
    }
    if (rec->exceptionCode == micant::abi::MICA_STATUS_ACCESS_VIOLATION && g_vehSkipRip != 0) {
        g_vehAvHits = g_vehAvHits + 1u;
        ctx->rip = g_vehSkipRip;
        g_vehSkipRip = 0;
        return micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION;
    }
    return micant::abi::MICA_EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) void ProbeUncommittedPage(volatile uint64_t* ptr) noexcept {
    uint64_t resumeRip = 0;
    __asm__ __volatile__("leaq 1f(%%rip), %0\n\t" : "=r"(resumeRip));
    g_vehSkipRip = resumeRip;
    __asm__ __volatile__(
        "movq $0x1234, (%0)\n\t"
        "1:\n\t"
        :
        : "r"(ptr)
        : "memory"
    );
}

static int RunCowChild(void* hOut) noexcept {
    void* hMap = OpenFileMappingW(micant::abi::MICA_FILE_MAP_COPY, 0, L"Global\\MicaCoW34");
    if (!hMap) {
        PrintLine(hOut, "[cow_child] FAIL: OpenFileMappingW(FILE_MAP_COPY) NULL");
        return 11;
    }
    void* view = MapViewOfFile(hMap, micant::abi::MICA_FILE_MAP_COPY, 0, 0, 0);
    if (!view) {
        PrintLine(hOut, "[cow_child] FAIL: MapViewOfFile(FILE_MAP_COPY) NULL");
        CloseHandle(hMap);
        return 12;
    }

    micant::abi::MicaMemoryBasicInfo mbi0{};
    if (VirtualQuery(view, &mbi0, sizeof(mbi0)) != sizeof(mbi0) ||
        mbi0.state != micant::abi::MICA_MEM_COMMIT ||
        mbi0.type != micant::abi::MICA_MEM_MAPPED ||
        mbi0.protect != micant::abi::MICA_PAGE_WRITECOPY) {
        PrintLine(hOut, "[cow_child] FAIL: VirtualQuery pre-CoW expected PAGE_WRITECOPY");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        return 13;
    }

    auto* p0 = static_cast<volatile uint64_t*>(view);
    auto* p1 = reinterpret_cast<volatile uint64_t*>(static_cast<uint8_t*>(view) + 4096);
    if (*p0 != COW_SEED_P0 || *p1 != COW_SEED_P1) {
        PrintLine(hOut, "[cow_child] FAIL: Shared CoW seed mismatch before write");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        return 14;
    }

    // Trigger real hardware Copy-on-Write #PF on Page 0 ONLY!
    *p0 = COW_CHILD_MUT;
    if (*p0 != COW_CHILD_MUT || *p1 != COW_SEED_P1) {
        PrintLine(hOut, "[cow_child] FAIL: Post-CoW write readback mismatch");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        return 15;
    }

    // Verify Page 0 transitioned to PAGE_READWRITE while Page 1 remains PAGE_WRITECOPY!
    micant::abi::MicaMemoryBasicInfo mbiAfter0{}, mbiAfter1{};
    VirtualQuery(view, &mbiAfter0, sizeof(mbiAfter0));
    VirtualQuery(static_cast<uint8_t*>(view) + 4096, &mbiAfter1, sizeof(mbiAfter1));
    if (mbiAfter0.protect != micant::abi::MICA_PAGE_READWRITE ||
        mbiAfter1.protect != micant::abi::MICA_PAGE_WRITECOPY) {
        PrintLine(hOut, "[cow_child] FAIL: Post-CoW page protection split mismatch");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        return 16;
    }

    PrintLine(hOut, "[cow_child] Hardware CoW Split on Page 0 PASS! (P0=RW Private | P1=WRITECOPY Shared)");
    UnmapViewOfFile(view);
    CloseHandle(hMap);
    return 0;
}

static bool SpawnChildAndExpect(const wchar_t* cmdConst, uint32_t expectedCode, uint32_t& outActual) noexcept {
    wchar_t cmdBuf[96]{};
    size_t i = 0;
    while (cmdConst[i] && i + 1 < 96) { cmdBuf[i] = cmdConst[i]; ++i; }
    cmdBuf[i] = L'\0';
    ProcessInformation pi{};
    if (!CreateProcessW(
            L"\\Windows\\System32\\win32_mm_vmm_test.exe", cmdBuf,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        outActual = 0xFFFFFFFFu;
        return false;
    }
    uint32_t w = WaitForSingleObject(pi.hProcess, 10000);
    uint32_t ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    outActual = ec;
    return (w == 0 && ec == expectedCode);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const char* cmdLine = GetCommandLineA();

    if (ContainsSubstr(cmdLine, "/cow-child")) {
        ExitProcess(static_cast<uint32_t>(RunCowChild(hOut)));
    }
    if (ContainsSubstr(cmdLine, "/stack-overflow")) {
        // Touch the hard bottom tripwire page of this process's live stack reservation (via VirtualQuery!)
        uint64_t stackProbe = 0ULL;
        micant::abi::MicaMemoryBasicInfo mbi{};
        uint64_t tripwireVa = 0x00000080001F0000ULL;
        if (VirtualQuery(&stackProbe, &mbi, sizeof(mbi)) >= sizeof(mbi) && mbi.allocationBase >= 0x10000ULL) {
            tripwireVa = mbi.allocationBase;
        }
        volatile uint64_t* tripwire = reinterpret_cast<volatile uint64_t*>(tripwireVa);
        *tripwire = 0x57AC0FEFULL;
        ExitProcess(99);
    }

    PrintLine(hOut, "==========================================================================");
    PrintLine(hOut, "  MicaNT Memory Manager (Mm): CoW, PAGE_GUARD, Reserve & Stack Suite (M34)");
    PrintLine(hOut, "==========================================================================");

    // --- Test 1: Cross-CR3 Hardware Copy-on-Write (Named Section + RO NTFS File Section) ---
    void* hSec = CreateFileMappingW(
        reinterpret_cast<void*>(-1), nullptr, micant::abi::MICA_PAGE_READWRITE, 0, 8192, L"Global\\MicaCoW34"
    );
    if (!hSec) {
        PrintLine(hOut, "[Test 1] FAIL: CreateFileMappingW(Global\\MicaCoW34) NULL");
        ExitProcess(1);
    }
    void* parentView = MapViewOfFile(hSec, micant::abi::MICA_FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!parentView) {
        PrintLine(hOut, "[Test 1] FAIL: MapViewOfFile parent NULL");
        CloseHandle(hSec);
        ExitProcess(2);
    }
    auto* pp0 = static_cast<volatile uint64_t*>(parentView);
    auto* pp1 = reinterpret_cast<volatile uint64_t*>(static_cast<uint8_t*>(parentView) + 4096);
    *pp0 = COW_SEED_P0;
    *pp1 = COW_SEED_P1;

    uint32_t cowEc = 0;
    if (!SpawnChildAndExpect(L"win32_mm_vmm_test.exe /cow-child", 0, cowEc)) {
        PrintLine(hOut, "[Test 1] FAIL: /cow-child failed");
        UnmapViewOfFile(parentView);
        CloseHandle(hSec);
        ExitProcess(3);
    }
    // Parent MUST still see original unmodified seed (child's write CoW-split into a private PFN!)
    if (*pp0 != COW_SEED_P0 || *pp1 != COW_SEED_P1) {
        PrintLine(hOut, "[Test 1] FAIL: Parent shared section was corrupted by child CoW write!");
        UnmapViewOfFile(parentView);
        CloseHandle(hSec);
        ExitProcess(4);
    }
    UnmapViewOfFile(parentView);
    CloseHandle(hSec);

    // Subtest 1b: FILE_MAP_COPY on a PAGE_READONLY NVMe NTFS file-backed section (C:\MicaNT\system.ini)
    void* hIni = CreateFileW(L"C:\\MicaNT\\system.ini", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    void* hIniSec = hIni ? CreateFileMappingW(hIni, nullptr, micant::abi::MICA_PAGE_READONLY, 0, 0, nullptr) : nullptr;
    void* iniCow = hIniSec ? MapViewOfFile(hIniSec, micant::abi::MICA_FILE_MAP_COPY, 0, 0, 0) : nullptr;
    void* iniRo  = hIniSec ? MapViewOfFile(hIniSec, micant::abi::MICA_FILE_MAP_READ, 0, 0, 0) : nullptr;
    if (!iniCow || !iniRo) {
        PrintLine(hOut, "[Test 1b] FAIL: RO NTFS file-backed FILE_MAP_COPY setup failed");
        ExitProcess(5);
    }
    uint32_t crcBefore = ComputeCrc32(static_cast<const uint8_t*>(iniCow), 142);
    auto* cowBytes = static_cast<volatile uint8_t*>(iniCow);
    uint8_t origB0 = cowBytes[0];
    cowBytes[0] = static_cast<uint8_t>(origB0 ^ 0x55u); // Hardware CoW split on RO file view!
    uint32_t crcAfterCow = ComputeCrc32(static_cast<const uint8_t*>(iniCow), 142);
    uint32_t crcUnderlyingRo = ComputeCrc32(static_cast<const uint8_t*>(iniRo), 142);
    UnmapViewOfFile(iniCow);
    UnmapViewOfFile(iniRo);
    CloseHandle(hIniSec);
    CloseHandle(hIni);
    if (crcBefore != 0x60186D8Eu || crcUnderlyingRo != 0x60186D8Eu || crcAfterCow == crcBefore) {
        PrintLine(hOut, "[Test 1b] FAIL: RO NTFS file CoW isolation mismatch");
        ExitProcess(6);
    }
    PrintLine(hOut, "[Test 1] Cross-CR3 + RO-File Hardware Copy-on-Write PASS! (Parent=Intact | NTFS RO=0x60186D8E)");

    // --- Test 2: Hardware One-Shot PAGE_GUARD (STATUS_GUARD_PAGE_VIOLATION 0x80000001) ---
    void* hVeh = AddVectoredExceptionHandler(1, reinterpret_cast<void*>(&MmVehHandler));
    if (!hVeh) {
        PrintLine(hOut, "[Test 2] FAIL: AddVectoredExceptionHandler NULL");
        ExitProcess(10);
    }
    void* guardPg = VirtualAlloc(nullptr, 4096, micant::abi::MICA_MEM_COMMIT | micant::abi::MICA_MEM_RESERVE, micant::abi::MICA_PAGE_READWRITE);
    if (!guardPg) {
        PrintLine(hOut, "[Test 2] FAIL: VirtualAlloc NULL");
        ExitProcess(11);
    }
    auto* gp64 = static_cast<volatile uint64_t*>(guardPg);
    *gp64 = 0xABCDEF0123456789ULL;
    uint32_t oldProt = 0;
    if (!VirtualProtect(guardPg, 4096, micant::abi::MICA_PAGE_READWRITE | micant::abi::MICA_PAGE_GUARD, &oldProt) ||
        oldProt != micant::abi::MICA_PAGE_READWRITE) {
        PrintLine(hOut, "[Test 2] FAIL: VirtualProtect(PAGE_GUARD) failed");
        ExitProcess(12);
    }
    micant::abi::MicaMemoryBasicInfo mbiG{};
    VirtualQuery(guardPg, &mbiG, sizeof(mbiG));
    if (mbiG.protect != (micant::abi::MICA_PAGE_READWRITE | micant::abi::MICA_PAGE_GUARD)) {
        PrintLine(hOut, "[Test 2] FAIL: VirtualQuery pre-touch missing PAGE_GUARD");
        ExitProcess(13);
    }

    // First access MUST raise STATUS_GUARD_PAGE_VIOLATION (0x80000001), strip guard, and retry!
    g_vehGuardHits = 0;
    uint64_t loadedVal = *gp64;
    // Second access MUST NOT fault (one-shot semantics!)
    *gp64 = 0x5566778899AABBCCULL;
    micant::abi::MicaMemoryBasicInfo mbiPostG{};
    VirtualQuery(guardPg, &mbiPostG, sizeof(mbiPostG));
    VirtualFree(guardPg, 0, micant::abi::MICA_MEM_RELEASE);

    if (loadedVal != 0xABCDEF0123456789ULL ||
        g_vehGuardHits != 1u ||
        g_vehLastCode != micant::abi::MICA_STATUS_GUARD_PAGE_VIOLATION ||
        g_vehLastAddr != reinterpret_cast<uint64_t>(guardPg) ||
        mbiPostG.protect != micant::abi::MICA_PAGE_READWRITE) {
        PrintLine(hOut, "[Test 2] FAIL: Hardware one-shot PAGE_GUARD semantics mismatch");
        ExitProcess(14);
    }
    PrintLine(hOut, "[Test 2] Hardware One-Shot PAGE_GUARD PASS! (0x80000001 Caught Once -> Stripped to RW)");

    // --- Test 3: Two-Phase MEM_RESERVE -> Lazy Demand-Zero MEM_COMMIT -> MEM_DECOMMIT -> MEM_RELEASE ---
    void* resBase = VirtualAlloc(nullptr, 32768, micant::abi::MICA_MEM_RESERVE, micant::abi::MICA_PAGE_READWRITE);
    if (!resBase) {
        PrintLine(hOut, "[Test 3] FAIL: VirtualAlloc(MEM_RESERVE) NULL");
        ExitProcess(20);
    }
    micant::abi::MicaMemoryBasicInfo mbiRes{};
    VirtualQuery(resBase, &mbiRes, sizeof(mbiRes));
    if (mbiRes.state != micant::abi::MICA_MEM_RESERVE || mbiRes.regionSize != 32768 || mbiRes.protect != 0) {
        PrintLine(hOut, "[Test 3] FAIL: VirtualQuery expected MEM_RESERVE 32768B");
        ExitProcess(21);
    }

    // Touching uncommitted Page 0 MUST raise STATUS_ACCESS_VIOLATION (0xC0000005)
    g_vehAvHits = 0;
    ProbeUncommittedPage(static_cast<volatile uint64_t*>(resBase));
    if (g_vehAvHits != 1u || g_vehLastCode != micant::abi::MICA_STATUS_ACCESS_VIOLATION) {
        PrintLine(hOut, "[Test 3] FAIL: Touching uncommitted MEM_RESERVE did not fault with 0xC0000005");
        ExitProcess(22);
    }

    // Commit ONLY Pages 2..3 (8 KiB) lazily (PTE_DEMAND_ZERO -> 0 PFNs until first access!)
    uint8_t* p2 = static_cast<uint8_t*>(resBase) + 8192;
    uint8_t* p3 = static_cast<uint8_t*>(resBase) + 12288;
    if (!VirtualAlloc(p2, 8192, micant::abi::MICA_MEM_COMMIT, micant::abi::MICA_PAGE_READWRITE)) {
        PrintLine(hOut, "[Test 3] FAIL: Sub-range VirtualAlloc(MEM_COMMIT) failed");
        ExitProcess(23);
    }

    micant::abi::MicaMemoryBasicInfo q0{}, q2{}, q4{};
    VirtualQuery(resBase, &q0, sizeof(q0));
    VirtualQuery(p2, &q2, sizeof(q2));
    VirtualQuery(static_cast<uint8_t*>(resBase) + 16384, &q4, sizeof(q4));
    if (q0.state != micant::abi::MICA_MEM_RESERVE || q0.regionSize != 8192 ||
        q2.state != micant::abi::MICA_MEM_COMMIT  || q2.regionSize != 8192 || q2.protect != micant::abi::MICA_PAGE_READWRITE ||
        q4.state != micant::abi::MICA_MEM_RESERVE || q4.regionSize != 16384) {
        PrintLine(hOut, "[Test 3] FAIL: Per-page VirtualQuery sub-region split mismatch");
        ExitProcess(24);
    }

    // Touch Page 2 -> Demand-Zero #PF commits fresh zeroed PFN!
    auto* p2u = reinterpret_cast<volatile uint64_t*>(p2);
    if (*p2u != 0ULL) {
        PrintLine(hOut, "[Test 3] FAIL: Lazy demand-zero page was not zero-filled");
        ExitProcess(25);
    }
    *p2u = 0x4242424234343434ULL;
    if (*p2u != 0x4242424234343434ULL) {
        PrintLine(hOut, "[Test 3] FAIL: Demand-zero page write readback mismatch");
        ExitProcess(26);
    }

    // Decommit Page 2 ONLY -> returns to MEM_RESERVE while Page 3 stays MEM_COMMIT!
    if (!VirtualFree(p2, 4096, micant::abi::MICA_MEM_DECOMMIT)) {
        PrintLine(hOut, "[Test 3] FAIL: VirtualFree(MEM_DECOMMIT) failed");
        ExitProcess(27);
    }
    micant::abi::MicaMemoryBasicInfo q2De{}, q3Keep{};
    VirtualQuery(p2, &q2De, sizeof(q2De));
    VirtualQuery(p3, &q3Keep, sizeof(q3Keep));
    if (q2De.state != micant::abi::MICA_MEM_RESERVE || q3Keep.state != micant::abi::MICA_MEM_COMMIT) {
        PrintLine(hOut, "[Test 3] FAIL: Post-DECOMMIT state mismatch");
        ExitProcess(28);
    }

    // Re-commit Page 2 -> MUST read back 0 (fresh zeroed PFN!)
    if (!VirtualAlloc(p2, 4096, micant::abi::MICA_MEM_COMMIT, micant::abi::MICA_PAGE_READWRITE) || *p2u != 0ULL) {
        PrintLine(hOut, "[Test 3] FAIL: Re-committed page was not freshly demand-zeroed");
        ExitProcess(29);
    }

    // Release entire 32 KiB reservation -> transitions to MEM_FREE
    if (!VirtualFree(resBase, 0, micant::abi::MICA_MEM_RELEASE)) {
        PrintLine(hOut, "[Test 3] FAIL: VirtualFree(MEM_RELEASE) failed");
        ExitProcess(30);
    }
    micant::abi::MicaMemoryBasicInfo qFree{};
    VirtualQuery(resBase, &qFree, sizeof(qFree));
    if (qFree.state != micant::abi::MICA_MEM_FREE) {
        PrintLine(hOut, "[Test 3] FAIL: Post-RELEASE state not MEM_FREE");
        ExitProcess(31);
    }
    RemoveVectoredExceptionHandler(hVeh);
    PrintLine(hOut, "[Test 3] Two-Phase MEM_RESERVE -> Demand-Zero MEM_COMMIT -> DECOMMIT -> RELEASE PASS!");

    // --- Test 4: Automatic Hardware Stack Guard Expansion + Isolated STATUS_STACK_OVERFLOW (0xC00000FD) ---
    // Probe 4 pages directly below this thread's live committed NT_TIB.StackLimit (gs:[0x10])!
    uint64_t kStackBase = 0x0000008000200000ULL;
#if defined(__x86_64__)
    __asm__ __volatile__("movq %%gs:0x10, %0" : "=r"(kStackBase));
#endif
    for (uint64_t pg = 1; pg <= 4; ++pg) {
        auto* spProbe = reinterpret_cast<volatile uint64_t*>(kStackBase - pg * 4096ULL + 128ULL);
        *spProbe = 0x57AC000000000000ULL | pg;
        if (*spProbe != (0x57AC000000000000ULL | pg)) {
            PrintLine(hOut, "[Test 4] FAIL: Auto-expanded stack page readback mismatch");
            ExitProcess(40);
        }
    }

    uint32_t soEc = 0;
    if (!SpawnChildAndExpect(L"win32_mm_vmm_test.exe /stack-overflow", micant::abi::MICA_STATUS_STACK_OVERFLOW, soEc)) {
        char errLine[160]{};
        AppendStr(errLine, sizeof(errLine), "[Test 4] FAIL: /stack-overflow expected 0xC00000FD got ");
        AppendHex32(errLine, sizeof(errLine), soEc);
        PrintLine(hOut, errLine);
        ExitProcess(41);
    }
    PrintLine(hOut, "[Test 4] Auto Stack Guard Expansion (+16 KiB) + Isolated STATUS_STACK_OVERFLOW (0xC00000FD) PASS!");

    PrintLine(hOut, "[win32_mm_vmm_test] ALL MILESTONE 34 MEMORY MANAGER (CoW/GUARD/RESERVE/STACK) TESTS PASSED!");
    ExitProcess(0);
}
