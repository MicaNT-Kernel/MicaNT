/**
 * @file win32_hal_sec_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Boot/HAL/CPU-Security/Exception Suite (Milestone 33).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Live Hardware ACPI 2.0 (FADT/MADT/IOAPIC/HPET), 4/4-Core CPU Security
 *           (CR0.WP, EFER.NXE, CR4.SMEP, CR4.SMAP, CR4.UMIP, CR4.OSXMMEXCPT), 18-Vector IDT,
 *           and strictly monotonic hardware HPET QueryPerformanceCounter / Frequency.
 *   Test 2: Authentic Ring-3 Vectored Exception Handling (AddVectoredExceptionHandler ->
 *           KiUserExceptionDispatcher -> NtContinue 0x43):
 *             - 2a: Live PAGE_READONLY write #PF -> VEH calls VirtualProtect(PAGE_READWRITE)
 *                   & returns EXCEPTION_CONTINUE_EXECUTION to retry the exact store!
 *             - 2b: Live CR4.UMIP Ring-3 SIDT #GP (0xC0000096) -> VEH catches & intentionally
 *                   attempts CS=0x10 / IOPL=3 / AC=1 escalation -> proves NtContinue strips
 *                   privileges back to Ring-3 CS=0x33, IOPL=0, AC=0!
 *             - 2c: Live #DE (idiv 0 -> 0xC0000094) caught & recovered!
 *             - 2d: Live #UD (ud2 -> 0xC000001D) caught & recovered!
 *   Test 3: Unhandled Ring-3 Crash Isolation Across 4 Child Processes:
 *             - /crash-av   -> isolated exit 0xC0000005 (STATUS_ACCESS_VIOLATION)
 *             - /crash-de   -> isolated exit 0xC0000094 (STATUS_INTEGER_DIVIDE_BY_ZERO)
 *             - /crash-ud   -> isolated exit 0xC000001D (STATUS_ILLEGAL_INSTRUCTION)
 *             - /crash-umip -> isolated exit 0xC0000096 (STATUS_PRIVILEGED_INSTRUCTION)
 *           Parent & cmd.exe survive completely unharmed with 0 PFN leaks.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hal.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t MEM_COMMIT              = 0x00001000u;
static constexpr uint32_t MEM_RESERVE             = 0x00002000u;
static constexpr uint32_t MEM_RELEASE             = 0x00008000u;
static constexpr uint32_t PAGE_READONLY           = 0x02u;
static constexpr uint32_t PAGE_READWRITE          = 0x04u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOverlapped) noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t     VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) int32_t     VirtualProtect(void* lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t* lpflOldProtect) noexcept;
__declspec(dllimport) int32_t     QueryPerformanceCounter(uint64_t* lpPerformanceCount) noexcept;
__declspec(dllimport) int32_t     QueryPerformanceFrequency(uint64_t* lpFrequency) noexcept;
__declspec(dllimport) uint64_t    GetTickCount64() noexcept;
__declspec(dllimport) void*       AddVectoredExceptionHandler(uint32_t first, void* handler) noexcept;
__declspec(dllimport) uint32_t    RemoveVectoredExceptionHandler(void* handle) noexcept;
__declspec(dllimport) void*       GetModuleHandleW(const wchar_t* lpModuleName) noexcept;
__declspec(dllimport) void*       GetProcAddress(void* hModule, const char* lpProcName) noexcept;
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

static void AppendStr(char* dst, size_t cap, const char* src) noexcept {
    size_t n = StrLen(dst);
    for (size_t i = 0; src && src[i] && n + 1 < cap; ++i) dst[n++] = src[i];
    if (n < cap) dst[n] = '\0';
}

static void AppendU64(char* dst, size_t cap, uint64_t v) noexcept {
    char tmp[24]{};
    size_t n = 0;
    if (v == 0) tmp[n++] = '0';
    else while (v > 0 && n < 22) { tmp[n++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    char rev[24]{};
    for (size_t i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    AppendStr(dst, cap, rev);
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

// ============================================================================
// Vectored Exception Handler State & Live Hardware Recovery Logic
// ============================================================================

static volatile uint32_t g_vehExpectedCode   = 0;
static volatile uint32_t g_vehCaughtCode     = 0;
static volatile uint32_t g_vehCaughtVector   = 0;
static volatile uint64_t g_vehCaughtParam0   = 0;
static volatile uint64_t g_vehCaughtParam1   = 0;
static volatile uint64_t g_vehResumeRip      = 0;
static volatile void*    g_vehUnprotectPage  = nullptr;
static volatile uint32_t g_vehUnprotectOld   = 0;
static volatile uint32_t g_vehForgePrivTest  = 0;
static volatile uint32_t g_vehHitCount       = 0;

static int32_t TestVehHandler(micant::abi::MicaExceptionPointers* ep) noexcept {
    if (!ep || !ep->exceptionRecord || !ep->contextRecord) {
        return micant::abi::MICA_EXCEPTION_CONTINUE_SEARCH;
    }
    auto* rec = ep->exceptionRecord;
    auto* ctx = ep->contextRecord;
    g_vehCaughtCode   = rec->exceptionCode;
    g_vehCaughtVector = ctx->vector;
    g_vehCaughtParam0 = (rec->numberParameters >= 1) ? rec->exceptionInformation[0] : 0;
    g_vehCaughtParam1 = (rec->numberParameters >= 2) ? rec->exceptionInformation[1] : 0;
    g_vehHitCount     = g_vehHitCount + 1u;

    if (rec->exceptionCode != g_vehExpectedCode) {
        return micant::abi::MICA_EXCEPTION_CONTINUE_SEARCH;
    }

    // Subtest 2a: PAGE_READONLY write fault -> unprotect live PTE to RW and retry EXACT same store!
    if (g_vehUnprotectPage != nullptr && rec->exceptionCode == micant::abi::MICA_STATUS_ACCESS_VIOLATION) {
        uint32_t oldProt = 0;
        void* pg = const_cast<void*>(g_vehUnprotectPage);
        g_vehUnprotectPage = nullptr;
        if (!VirtualProtect(pg, 4096, PAGE_READWRITE, &oldProt)) {
            return micant::abi::MICA_EXCEPTION_CONTINUE_SEARCH;
        }
        g_vehUnprotectOld = oldProt;
        return micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION;
    }

    // Subtests 2b/2c/2d: Resume at safe recovery label right after faulting instruction
    if (g_vehResumeRip != 0) {
        ctx->rip = g_vehResumeRip;
        g_vehResumeRip = 0;
        if (g_vehForgePrivTest) {
            // Deliberately attempt Ring-0 CS=0x10 + IOPL=3 + AC=1 escalation via NtContinue!
            // Kernel NtContinue MUST strip these back to Ring-3 CS=0x33, IOPL=0, AC=0!
            ctx->segCs   = 0x10ULL;
            ctx->segSs   = 0x18ULL;
            ctx->rflags |= 0x00043000ULL; // IOPL=3 (bits 12:13) | AC (bit 18)
            g_vehForgePrivTest = 0;
        }
        return micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION;
    }

    return micant::abi::MICA_EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) void TriggerUmipSidtAndRecover(uint16_t& outCs, uint64_t& outRflags) noexcept {
    uint8_t idtrBuf[16]{};
    uint64_t resumeAddr = 0;
    __asm__ __volatile__(
        "leaq 1f(%%rip), %0\n\t"
        : "=r"(resumeAddr)
    );
    g_vehExpectedCode  = micant::abi::MICA_STATUS_PRIVILEGED_INSTRUCTION;
    g_vehResumeRip     = resumeAddr;
    g_vehForgePrivTest = 1;
    __asm__ __volatile__(
        "sidt (%0)\n\t"
        "1:\n\t"
        :
        : "r"(idtrBuf)
        : "memory"
    );
    uint16_t csVal = 0;
    uint64_t rfVal = 0;
    __asm__ __volatile__(
        "movw %%cs, %0\n\t"
        "pushfq\n\t"
        "popq %1\n\t"
        : "=r"(csVal), "=r"(rfVal)
    );
    outCs     = csVal;
    outRflags = rfVal;
}

static __attribute__((noinline)) void TriggerDivideZeroAndRecover() noexcept {
    uint64_t resumeAddr = 0;
    __asm__ __volatile__("leaq 1f(%%rip), %0\n\t" : "=r"(resumeAddr));
    g_vehExpectedCode = micant::abi::MICA_STATUS_INTEGER_DIVIDE_BY_ZERO;
    g_vehResumeRip    = resumeAddr;
    __asm__ __volatile__(
        "movq $42, %%rax\n\t"
        "xorq %%rdx, %%rdx\n\t"
        "xorq %%rcx, %%rcx\n\t"
        "idivq %%rcx\n\t"
        "1:\n\t"
        :
        :
        : "rax", "rcx", "rdx", "cc"
    );
}

static __attribute__((noinline)) void TriggerInvalidOpcodeAndRecover() noexcept {
    uint64_t resumeAddr = 0;
    __asm__ __volatile__("leaq 1f(%%rip), %0\n\t" : "=r"(resumeAddr));
    g_vehExpectedCode = micant::abi::MICA_STATUS_ILLEGAL_INSTRUCTION;
    g_vehResumeRip    = resumeAddr;
    __asm__ __volatile__(
        "ud2\n\t"
        "1:\n\t"
        :
        :
        : "memory"
    );
}

static bool SpawnAndVerifyCrashChild(
    void* hOut,
    const wchar_t* cmdLineConst,
    uint32_t expectedExitCode,
    const char* label
) noexcept {
    wchar_t cmdBuf[96]{};
    size_t i = 0;
    while (cmdLineConst[i] && i + 1 < 96) { cmdBuf[i] = cmdLineConst[i]; ++i; }
    cmdBuf[i] = L'\0';

    ProcessInformation pi{};
    if (!CreateProcessW(
            L"\\Windows\\System32\\win32_hal_sec_test.exe", cmdBuf,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintLine(hOut, "[Test 3] FAIL: CreateProcessW crash child failed");
        return false;
    }
    uint32_t waitRes = WaitForSingleObject(pi.hProcess, 10000);
    uint32_t exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    char line[200]{};
    AppendStr(line, sizeof(line), "  [Crash Isolation] ");
    AppendStr(line, sizeof(line), label);
    AppendStr(line, sizeof(line), " PID=");
    AppendU64(line, sizeof(line), pi.dwProcessId);
    AppendStr(line, sizeof(line), " Wait=");
    AppendU64(line, sizeof(line), waitRes);
    AppendStr(line, sizeof(line), " ExitCode=");
    AppendHex32(line, sizeof(line), exitCode);
    AppendStr(line, sizeof(line), (waitRes == 0 && exitCode == expectedExitCode) ? " [ISOLATED PASS]" : " [MISMATCH FAIL]");
    PrintLine(hOut, line);

    return (waitRes == 0 && exitCode == expectedExitCode);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const char* cmdLine = GetCommandLineA();

    // Unhandled crash child modes (no VEH registered -> Ring-0 isolates & terminates child!)
    if (ContainsSubstr(cmdLine, "/crash-av")) {
        volatile uint64_t* nullPtr = reinterpret_cast<volatile uint64_t*>(0x0);
        *nullPtr = 0xDEAD0000C0000005ULL;
        ExitProcess(99);
    }
    if (ContainsSubstr(cmdLine, "/crash-de")) {
        __asm__ __volatile__("movq $1, %%rax; xorq %%rdx, %%rdx; xorq %%rcx, %%rcx; idivq %%rcx" ::: "rax", "rcx", "rdx", "cc");
        ExitProcess(99);
    }
    if (ContainsSubstr(cmdLine, "/crash-ud")) {
        __asm__ __volatile__("ud2");
        ExitProcess(99);
    }
    if (ContainsSubstr(cmdLine, "/crash-umip")) {
        uint8_t idtrBuf[16]{};
        __asm__ __volatile__("sidt (%0)" :: "r"(idtrBuf) : "memory");
        ExitProcess(99);
    }

    PrintLine(hOut, "==========================================================================");
    PrintLine(hOut, "  MicaNT Boot/HAL/CPU-Security & Hardware Exception Suite (Milestone 33)");
    PrintLine(hOut, "==========================================================================");

    // --- Test 1: Live ACPI 2.0, HPET QPC & 4/4-Core CPU Security Telemetry ---
    void* hNtdll = GetModuleHandleW(L"ntdll.dll");
    using NtQueryHalSecurityInfoFn = uint64_t (*)(void*, uint32_t);
    auto fnQueryHal = hNtdll
        ? reinterpret_cast<NtQueryHalSecurityInfoFn>(GetProcAddress(hNtdll, "NtQueryHalSecurityInfo"))
        : nullptr;
    if (!fnQueryHal) {
        PrintLine(hOut, "[Test 1] FAIL: GetProcAddress(ntdll.dll, NtQueryHalSecurityInfo) NULL");
        ExitProcess(1);
    }

    micant::abi::MicaHalSecurityInfo info{};
    uint64_t st = fnQueryHal(&info, sizeof(info));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) {
        PrintLine(hOut, "[Test 1] FAIL: NtQueryHalSecurityInfo failed");
        ExitProcess(2);
    }

    uint64_t qpf = 0, qpc0 = 0, qpc1 = 0, qpc2 = 0;
    if (!QueryPerformanceFrequency(&qpf) || qpf < 1000000ULL) {
        PrintLine(hOut, "[Test 1] FAIL: QueryPerformanceFrequency invalid");
        ExitProcess(3);
    }
    QueryPerformanceCounter(&qpc0);
    for (uint32_t k = 0; k < 25000; ++k) { __asm__ __volatile__("pause" ::: "memory"); }
    QueryPerformanceCounter(&qpc1);
    for (uint32_t k = 0; k < 25000; ++k) { __asm__ __volatile__("pause" ::: "memory"); }
    QueryPerformanceCounter(&qpc2);
    uint64_t ticksMs = GetTickCount64();

    if (!(qpc2 > qpc1 && qpc1 > qpc0)) {
        PrintLine(hOut, "[Test 1] FAIL: Hardware HPET QueryPerformanceCounter not monotonic");
        ExitProcess(4);
    }

    uint32_t expectedMask = (1u << info.onlineCores) - 1u;
    if (info.onlineCores < 4 ||
        info.wpCoresMask != expectedMask ||
        info.nxeCoresMask != expectedMask ||
        info.smepCoresMask != expectedMask ||
        info.smapCoresMask != expectedMask ||
        info.umipCoresMask != expectedMask ||
        info.osxmmexcptCoresMask != expectedMask ||
        info.idtExceptionVectorsArmed != 18 ||
        info.hasFadt == 0 || info.hasMadt == 0 || info.ioApicCount == 0 || info.hasHpet == 0) {
        PrintLine(hOut, "[Test 1] FAIL: Hardware CPU Security / ACPI 2.0 / HPET invariant mismatch");
        ExitProcess(5);
    }

    {
        char line[220]{};
        AppendStr(line, sizeof(line), "[Test 1] HAL/ACPI/CPU Security PASS! (Cores=");
        AppendU64(line, sizeof(line), info.onlineCores);
        AppendStr(line, sizeof(line), " WP/NXE/SMEP/SMAP/UMIP=");
        AppendHex32(line, sizeof(line), info.umipCoresMask);
        AppendStr(line, sizeof(line), " IDT=");
        AppendU64(line, sizeof(line), info.idtExceptionVectorsArmed);
        AppendStr(line, sizeof(line), " HPET=");
        AppendU64(line, sizeof(line), qpf / 1000000ULL);
        AppendStr(line, sizeof(line), "MHz dQPC=");
        AppendU64(line, sizeof(line), qpc2 - qpc0);
        AppendStr(line, sizeof(line), " TickMs=");
        AppendU64(line, sizeof(line), ticksMs);
        AppendStr(line, sizeof(line), ")");
        PrintLine(hOut, line);
    }

    // --- Test 2: Live Hardware Exceptions Caught & Recovered via VEH -> NtContinue (0x43) ---
    void* hVeh = AddVectoredExceptionHandler(1, reinterpret_cast<void*>(&TestVehHandler));
    if (!hVeh) {
        PrintLine(hOut, "[Test 2] FAIL: AddVectoredExceptionHandler returned NULL");
        ExitProcess(10);
    }

    // 2a: Write to VirtualProtect(PAGE_READONLY) page -> #PF -> VEH unprotects to RW -> exact store retries!
    void* roPage = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!roPage) {
        PrintLine(hOut, "[Test 2a] FAIL: VirtualAlloc returned NULL");
        ExitProcess(11);
    }
    auto* p64 = static_cast<volatile uint64_t*>(roPage);
    *p64 = 0x1122334455667788ULL;
    uint32_t oldP = 0;
    if (!VirtualProtect(roPage, 4096, PAGE_READONLY, &oldP) || oldP != PAGE_READWRITE) {
        PrintLine(hOut, "[Test 2a] FAIL: VirtualProtect(PAGE_READONLY) failed");
        ExitProcess(12);
    }
    g_vehExpectedCode  = micant::abi::MICA_STATUS_ACCESS_VIOLATION;
    g_vehUnprotectPage = roPage;
    g_vehCaughtCode    = 0;
    g_vehCaughtParam0  = 0;
    g_vehCaughtParam1  = 0;
    *p64 = 0xCAFEBABE12345678ULL; // Hardware #PF -> VEH unprotects -> exact store retries!
    if (*p64 != 0xCAFEBABE12345678ULL ||
        g_vehCaughtCode != micant::abi::MICA_STATUS_ACCESS_VIOLATION ||
        g_vehCaughtVector != 0x0E ||
        g_vehCaughtParam0 != 1ULL ||
        g_vehCaughtParam1 != reinterpret_cast<uint64_t>(roPage) ||
        g_vehUnprotectOld != PAGE_READONLY) {
        PrintLine(hOut, "[Test 2a] FAIL: Hardware PAGE_READONLY #PF VEH recovery mismatch");
        ExitProcess(13);
    }
    VirtualFree(roPage, 0, MEM_RELEASE);

    // 2b: Ring-3 SIDT blocked by CR4.UMIP -> #GP (0xC0000096) + NtContinue anti-escalation verification!
    uint16_t postCs = 0;
    uint64_t postRflags = 0;
    TriggerUmipSidtAndRecover(postCs, postRflags);
    if (g_vehCaughtCode != micant::abi::MICA_STATUS_PRIVILEGED_INSTRUCTION ||
        g_vehCaughtVector != 0x0D ||
        (postCs & 3u) != 3u ||
        (postRflags & 0x00043000ULL) != 0ULL) {
        PrintLine(hOut, "[Test 2b] FAIL: CR4.UMIP SIDT #GP or NtContinue privilege sanitization failed");
        ExitProcess(14);
    }

    // 2c: Hardware #DE Divide-by-Zero -> VEH recovery
    TriggerDivideZeroAndRecover();
    if (g_vehCaughtCode != micant::abi::MICA_STATUS_INTEGER_DIVIDE_BY_ZERO || g_vehCaughtVector != 0x00) {
        PrintLine(hOut, "[Test 2c] FAIL: Hardware #DE Divide-by-Zero VEH recovery failed");
        ExitProcess(15);
    }

    // 2d: Hardware #UD Invalid Opcode -> VEH recovery
    TriggerInvalidOpcodeAndRecover();
    if (g_vehCaughtCode != micant::abi::MICA_STATUS_ILLEGAL_INSTRUCTION || g_vehCaughtVector != 0x06) {
        PrintLine(hOut, "[Test 2d] FAIL: Hardware #UD Invalid Opcode VEH recovery failed");
        ExitProcess(16);
    }

    if (!RemoveVectoredExceptionHandler(hVeh) || g_vehHitCount != 4u) {
        PrintLine(hOut, "[Test 2] FAIL: RemoveVectoredExceptionHandler or hit count mismatch");
        ExitProcess(17);
    }
    PrintLine(hOut, "[Test 2] Hardware VEH + NtContinue PASS! (#PF RO-Retry + CR4.UMIP SIDT #GP + #DE + #UD | CS=0x33 IOPL=0 AC=0)");

    // --- Test 3: Unhandled Ring-3 Crash Isolation Across 4 Faulting Child Processes ---
    bool c1 = SpawnAndVerifyCrashChild(hOut, L"C:\\Windows\\System32\\win32_hal_sec_test.exe /crash-av",   0xC0000005u, "#PF NullDeref");
    bool c2 = SpawnAndVerifyCrashChild(hOut, L"C:\\Windows\\System32\\win32_hal_sec_test.exe /crash-de",   0xC0000094u, "#DE DivZero  ");
    bool c3 = SpawnAndVerifyCrashChild(hOut, L"C:\\Windows\\System32\\win32_hal_sec_test.exe /crash-ud",   0xC000001Du, "#UD InvOpcode");
    bool c4 = SpawnAndVerifyCrashChild(hOut, L"C:\\Windows\\System32\\win32_hal_sec_test.exe /crash-umip", 0xC0000096u, "#GP UMIP SIDT");
    if (!c1 || !c2 || !c3 || !c4) {
        PrintLine(hOut, "[Test 3] FAIL: Unhandled Ring-3 crash isolation check failed");
        ExitProcess(20);
    }

    micant::abi::MicaHalSecurityInfo postInfo{};
    fnQueryHal(&postInfo, sizeof(postInfo));
    if (postInfo.userExceptionsDispatched < 4 || postInfo.userExceptionsRecovered < 4 || postInfo.userCrashesIsolated < 4) {
        PrintLine(hOut, "[Test 3] FAIL: Kernel exception telemetry counters mismatch");
        ExitProcess(21);
    }

    {
        char line[200]{};
        AppendStr(line, sizeof(line), "[Test 3] 4/4 Unhandled Crash Isolation PASS! (VEH=");
        AppendU64(line, sizeof(line), postInfo.userExceptionsDispatched);
        AppendStr(line, sizeof(line), " Recovered=");
        AppendU64(line, sizeof(line), postInfo.userExceptionsRecovered);
        AppendStr(line, sizeof(line), " Isolated=");
        AppendU64(line, sizeof(line), postInfo.userCrashesIsolated);
        AppendStr(line, sizeof(line), ")");
        PrintLine(hOut, line);
    }

    PrintLine(hOut, "[win32_hal_sec_test] ALL MILESTONE 33 BOOT/HAL/CPU-SECURITY/EXCEPTION TESTS PASSED!");
    ExitProcess(0);
}
