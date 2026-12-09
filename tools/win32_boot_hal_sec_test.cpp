/**
 * @file win32_boot_hal_sec_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Boot KASLR, Kernel W^X, Read-Only IDT,
 *        I/O APIC + CMOS RTC + ACPI _S5 HAL, Canonical KUSER_SHARED_DATA (0x7FFE0000),
 *        4-Core CPU Security & Physical AP Core Exception Suite (Milestone 43).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: UEFI KASLR Slide, FIPS 180-4 SHA-256 Kernel Measurement, Hardware Boot
 *           Entropy (RDRAND/RDTSC/MemMap), Kernel W^X (R-X / R--NX / RW-NX) &
 *           Hardware Read-Only 4 KiB IDT (RW=0, U=0, NX=1).
 *   Test 2: Masked 8259A PIC, Hardware I/O APIC MMIO, CMOS MC146818 UTC Wall Clock
 *           (NT 100-ns FILETIME), Live I/O APIC IRQ8 (Vector 0x34 >= 4 IRQs), &
 *           ACPI DSDT AML _S5 Soft-Off Discovery.
 *   Test 3: Canonical KUSER_SHARED_DATA @ 0x00000000'7FFE0000 Zero-Syscall
 *           GetTickCount64(), GetSystemTimeAsFileTime(), IsProcessorFeaturePresent(),
 *           Monotonic 100 Hz Advancement & Hardware Read-Only Write #PF Catch!
 *   Test 4: 4-Core Per-CPU Hardware Security (WP/NXE/SMEP/SMAP/UMIP/PCE_LOCK/
 *           DR7_CLEAN/IST123 == 0xF) + Live Ring-3 RDPMC (#GP), SIDT (#GP UMIP),
 *           INT3 (#BP) & DEP/NX Heap Execution (#PF param[0]==8) VEH Recovery!
 *   Test 5: Full SMP-Aware Ring-3 Hardware Exceptions (#PF Read-Only Write,
 *           #DE Divide-by-Zero & RDPMC #GP) Delivered & Recovered Directly on
 *           Physical AP Core 2 (GetCurrentProcessorNumber() == 2 throughout!).
 *   Test 6: Hardware-Seeded RFC 8439 ChaCha20 CSPRNG (GenRandomMica -> 0xB4)
 *           256-Byte Uniqueness & Entropy Verification.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/boot_hal_sec.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t MEM_COMMIT_RESERVE      = 0x00003000u;
static constexpr uint32_t MEM_RELEASE_VAL         = 0x00008000u;
static constexpr uint32_t PAGE_READONLY_VAL       = 0x00000002u;
static constexpr uint32_t PAGE_READWRITE_VAL      = 0x00000004u;
static constexpr int32_t  EXCEPTION_CONTINUE_EXEC = -1;
static constexpr int32_t  EXCEPTION_CONTINUE_SRCH = 0;

struct ExceptionPointers {
    micant::abi::MicaExceptionRecord* exceptionRecord;
    micant::abi::MicaContext64*       contextRecord;
};

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* addr, size_t size, uint32_t allocType, uint32_t protect) noexcept;
__declspec(dllimport) int32_t  VirtualProtect(void* addr, size_t size, uint32_t newProt, uint32_t* oldProt) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* addr, size_t size, uint32_t freeType) noexcept;
__declspec(dllimport) void*    AddVectoredExceptionHandler(uint32_t first, void* handler) noexcept;
__declspec(dllimport) uint32_t RemoveVectoredExceptionHandler(void* handle) noexcept;
__declspec(dllimport) uint64_t GetTickCount64() noexcept;
__declspec(dllimport) void     GetSystemTimeAsFileTime(micant::abi::MicaFileTime* lpFt) noexcept;
__declspec(dllimport) int32_t  IsProcessorFeaturePresent(uint32_t processorFeature) noexcept;
__declspec(dllimport) int32_t  QueryBootHalSecurityMica(micant::abi::MicaBootHalSecTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t  GenRandomMica(void* outBuf, uint32_t byteLen) noexcept;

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

static void*    g_hOut = nullptr;
static char     g_lineBuf[256]{};
static uint32_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0u) return;
    uint32_t written = 0;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &written, nullptr);
    g_lineLen = 0u;
}

static void printStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    for (uint32_t i = 0; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printU64(uint64_t v) noexcept {
    char buf[24];
    int i = 0;
    if (v == 0) { buf[i++] = '0'; }
    else {
        char rev[24]; int n = 0;
        while (v > 0 && n < 22) { rev[n++] = static_cast<char>('0' + (v % 10)); v /= 10; }
        while (n > 0) buf[i++] = rev[--n];
    }
    buf[i] = '\0';
    printStr(buf);
}

static void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0'; buf[1] = 'x';
    int start = 0;
    while (start < 15 && ((v >> ((15 - start) * 4)) & 0xFULL) == 0) start++;
    int pos = 2;
    for (int i = start; i < 16; ++i) {
        buf[pos++] = kHex[(v >> ((15 - i) * 4)) & 0xFULL];
    }
    buf[pos] = '\0';
    printStr(buf);
}

// ============================================================================
// Shared VEH Fault Recovery Harness (Works Identically on BSP & Physical APs!)
// ============================================================================
static volatile uint64_t g_resumeRip     = 0;
static volatile uint32_t g_lastExcCode   = 0;
static volatile uint64_t g_lastExcParam0 = 0;
static volatile uint64_t g_lastExcParam1 = 0;
static volatile uint32_t g_lastExcCore   = 0xFFFFFFFFu;
static volatile uint32_t g_vehHits       = 0;

static int32_t BootHalSecVehHandler(ExceptionPointers* ep) noexcept {
    if (!ep || !ep->exceptionRecord || !ep->contextRecord || g_resumeRip == 0) {
        return EXCEPTION_CONTINUE_SRCH;
    }
    g_lastExcCode   = ep->exceptionRecord->exceptionCode;
    g_lastExcParam0 = (ep->exceptionRecord->numberParameters >= 1) ? ep->exceptionRecord->exceptionInformation[0] : 0ULL;
    g_lastExcParam1 = (ep->exceptionRecord->numberParameters >= 2) ? ep->exceptionRecord->exceptionInformation[1] : 0ULL;
    g_lastExcCore   = GetCurrentProcessorNumber();
    g_vehHits = g_vehHits + 1u;
    uint64_t target = g_resumeRip;
    g_resumeRip = 0;
    ep->contextRecord->rip = target;
    return EXCEPTION_CONTINUE_EXEC;
}

static void clearTrapRecord() noexcept {
    g_lastExcCode   = 0;
    g_lastExcParam0 = 0;
    g_lastExcParam1 = 0;
    g_lastExcCore   = 0xFFFFFFFFu;
}

__attribute__((noinline)) static void triggerWriteFault(uint64_t addr) noexcept {
    clearTrapRecord();
#if defined(__x86_64__)
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %0\n\t"
        "movl $0xDEADBEEF, (%1)\n\t"
        "1:\n\t"
        : "=m"(g_resumeRip)
        : "r"(addr)
        : "rax", "memory"
    );
#else
    (void)addr;
#endif
}

__attribute__((noinline)) static void triggerRdpmcTrap() noexcept {
    clearTrapRecord();
#if defined(__x86_64__)
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %0\n\t"
        "xorl %%ecx, %%ecx\n\t"
        "rdpmc\n\t"
        "1:\n\t"
        : "=m"(g_resumeRip)
        :
        : "rax", "rcx", "rdx", "memory"
    );
#endif
}

__attribute__((noinline)) static void triggerSidtTrap() noexcept {
    clearTrapRecord();
    uint8_t idtrOut[10]{};
#if defined(__x86_64__)
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %0\n\t"
        "sidt (%1)\n\t"
        "1:\n\t"
        : "=m"(g_resumeRip)
        : "r"(idtrOut)
        : "rax", "memory"
    );
#else
    (void)idtrOut;
#endif
}

__attribute__((noinline)) static void triggerInt3Trap() noexcept {
    clearTrapRecord();
#if defined(__x86_64__)
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %0\n\t"
        "int3\n\t"
        "1:\n\t"
        : "=m"(g_resumeRip)
        :
        : "rax", "memory"
    );
#endif
}

__attribute__((noinline)) static void triggerDivZeroTrap() noexcept {
    clearTrapRecord();
#if defined(__x86_64__)
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %0\n\t"
        "movl $42, %%eax\n\t"
        "xorl %%edx, %%edx\n\t"
        "xorl %%ecx, %%ecx\n\t"
        "divl %%ecx\n\t"
        "1:\n\t"
        : "=m"(g_resumeRip)
        :
        : "rax", "rcx", "rdx", "memory"
    );
#endif
}

__attribute__((noinline)) static void triggerDepNxExecTrap(void* nonExecCodePage) noexcept {
    clearTrapRecord();
#if defined(__x86_64__)
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %0\n\t"
        "jmp *%1\n\t"
        "1:\n\t"
        : "=m"(g_resumeRip)
        : "r"(nonExecCodePage)
        : "rax", "memory"
    );
#else
    (void)nonExecCodePage;
#endif
}

} // namespace

extern "C" void WinMainEntry() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=================================================================\r\n");
    printStr("  MicaNT Milestone 44: 100% Clean-Room Boot, HAL & CPU Security\r\n");
    printStr("  (0-Syscall PE32+ | High-Half 0xFFFFF800 + Ed25519 + BCD +\r\n");
    printStr("   BootHive/Drivers + UEFI RT SetVirtualAddressMap + W^X/SMP)\r\n");
    printStr("=================================================================\r\n");

    uint32_t passed = 0u;
    void* hVeh = AddVectoredExceptionHandler(1u, reinterpret_cast<void*>(&BootHalSecVehHandler));

    micant::abi::MicaBootHalSecTelemetry tel{};
    int32_t qOk = QueryBootHalSecurityMica(&tel);

    // ------------------------------------------------------------------------
    // TEST 1: UEFI KASLR, SHA-256 Measurement, Boot Entropy, Kernel W^X, RO-IDT
    // ------------------------------------------------------------------------
    bool shaNonZero = false;
    for (int i = 0; i < 32; ++i) {
        if (tel.ntoskrnlSha256[i] != 0) { shaNonZero = true; break; }
    }
    bool idtPteRoNx = ((tel.idtPteRaw & 1ULL) == 1ULL) &&
                      ((tel.idtPteRaw & 2ULL) == 0ULL) &&
                      ((tel.idtPteRaw & 4ULL) == 0ULL) &&
                      ((tel.idtPteRaw >> 63) == 1ULL);
    bool t1 = (qOk != 0) &&
              (tel.bootSecValid == 1u) &&
              (tel.kernelImageBase != 0ULL && (tel.kernelImageBase & 0xFFFULL) == 0ULL) &&
              (tel.kaslrSlide >= 0x10000ULL && (tel.kaslrSlide & 0xFFFULL) == 0ULL) &&
              shaNonZero &&
              ((tel.entropySourceMask & micant::abi::MICA_ENTROPY_RDTSC) != 0u) &&
              ((tel.entropySourceMask & micant::abi::MICA_ENTROPY_RDRAND) != 0u) &&
              (tel.kernelWxActive == 1u) &&
              (tel.kernelCodePagesRx > 0u && tel.kernelRoPagesRNx > 0u && tel.kernelDataPagesRwNx > 0u) &&
              (tel.idtReadOnlyLocked == 1u) &&
              ((tel.idtBaseVa & 0xFFFULL) == 0ULL) &&
              idtPteRoNx;

    printStr("[Test 1] UEFI KASLR + SHA-256 + Kernel W^X + Read-Only IDT: ");
    printStr("Base="); printHex64(tel.kernelImageBase);
    printStr(" Slide=+"); printHex64(tel.kaslrSlide);
    printStr(" Ent="); printHex64(tel.entropySourceMask);
    printStr(" W^X(RX/RO/RW)="); printU64(tel.kernelCodePagesRx);
    printStr("/"); printU64(tel.kernelRoPagesRNx);
    printStr("/"); printU64(tel.kernelDataPagesRwNx);
    printStr(" IDT_PTE="); printHex64(tel.idtPteRaw);
    printStr(t1 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t1) passed++;

    // ------------------------------------------------------------------------
    // TEST 2: Masked 8259A PIC, I/O APIC MMIO, CMOS UTC RTC + Live IRQ8 & ACPI _S5
    // ------------------------------------------------------------------------
    bool t2 = (tel.pic8259Masked == 1u) &&
              (tel.ioApicOnline == 1u && tel.ioApicMaxRedir >= 24u) &&
              (tel.rtcYear >= 2024u && tel.rtcMonth >= 1u && tel.rtcMonth <= 12u && tel.rtcDay >= 1u && tel.rtcDay <= 31u) &&
              (tel.rtcBootFileTime100ns >= 133485408000000000ULL) &&
              (tel.rtcIrqVector == 0x34u && tel.rtcIrqCount >= 4u) &&
              (tel.acpiHasS5 == 1u);

    printStr("[Test 2] 8259A Masked + I/O APIC + CMOS RTC IRQ8 + ACPI _S5: ");
    printStr("IOAPIC_MaxRedir="); printU64(tel.ioApicMaxRedir);
    printStr(" UTC="); printU64(tel.rtcYear); printStr("-"); printU64(tel.rtcMonth); printStr("-"); printU64(tel.rtcDay);
    printStr(" IRQ8="); printU64(tel.rtcIrqCount);
    printStr(" S5_SLP="); printU64(tel.acpiS5SlpTypA);
    printStr(t2 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t2) passed++;

    // ------------------------------------------------------------------------
    // TEST 3: Canonical KUSER_SHARED_DATA @ 0x7FFE0000 (0-Syscall APIs + RO #PF)
    // ------------------------------------------------------------------------
    const auto* kusd = reinterpret_cast<const micant::abi::MicaKUserSharedData64*>(
        micant::abi::MICA_KUSER_SHARED_DATA_VA
    );
    uint64_t tick1 = GetTickCount64();
    micant::abi::MicaFileTime ft1{};
    GetSystemTimeAsFileTime(&ft1);
    uint64_t ft1Quad = (static_cast<uint64_t>(ft1.dwHighDateTime) << 32) | ft1.dwLowDateTime;
    int32_t pfNx     = IsProcessorFeaturePresent(micant::abi::MICA_PF_NX_ENABLED);
    int32_t pfSse2   = IsProcessorFeaturePresent(micant::abi::MICA_PF_XMMI64_AVAILABLE);
    int32_t pfRdrand = IsProcessorFeaturePresent(micant::abi::MICA_PF_RDRAND_AVAILABLE);

    Sleep(35u);
    uint64_t tick2 = GetTickCount64();
    micant::abi::MicaFileTime ft2{};
    GetSystemTimeAsFileTime(&ft2);
    uint64_t ft2Quad = (static_cast<uint64_t>(ft2.dwHighDateTime) << 32) | ft2.dwLowDateTime;

    // Prove Ring-3 write to 0x7FFE0000 triggers hardware #PF (STATUS_ACCESS_VIOLATION, write=1)!
    triggerWriteFault(micant::abi::MICA_KUSER_SHARED_DATA_VA);
    bool kusdRoFaultOk = (g_lastExcCode == micant::abi::MICA_STATUS_ACCESS_VIOLATION) &&
                         (g_lastExcParam0 == 1ULL) &&
                         (g_lastExcParam1 == micant::abi::MICA_KUSER_SHARED_DATA_VA);

    bool kusdPteOk = ((tel.kuserSharedPteRaw & 1ULL) == 1ULL) &&
                     ((tel.kuserSharedPteRaw & 2ULL) == 0ULL) &&
                     ((tel.kuserSharedPteRaw & 4ULL) == 4ULL) &&
                     ((tel.kuserSharedPteRaw >> 63) == 1ULL);

    bool t3 = (tel.kuserSharedMapped == 1u) && kusdPteOk &&
              (kusd->ntMajorVersion == 10u && kusd->ntBuildNumber == 26100u &&
               kusd->activeProcessorCount == 4u && kusd->qpcFrequency > 0ULL) &&
              (tick2 > tick1) && (ft2Quad > ft1Quad) && (ft1Quad >= tel.rtcBootFileTime100ns) &&
              (pfNx == 1 && pfSse2 == 1 && pfRdrand == 1) &&
              kusdRoFaultOk;

    printStr("[Test 3] KUSER_SHARED_DATA @ 0x7FFE0000 (0-Syscall + RO #PF): ");
    printStr("Tick="); printU64(tick1); printStr("->"); printU64(tick2);
    printStr(" Build="); printU64(kusd->ntBuildNumber);
    printStr(" PF(NX/SSE2/RDRAND)="); printU64(static_cast<uint64_t>(pfNx));
    printStr("/"); printU64(static_cast<uint64_t>(pfSse2));
    printStr("/"); printU64(static_cast<uint64_t>(pfRdrand));
    printStr(" RO_WritePF="); printHex64(g_lastExcCode);
    printStr(t3 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t3) passed++;

    // ------------------------------------------------------------------------
    // TEST 4: 4-Core CPU Security Masks + Live Ring-3 RDPMC / SIDT / INT3 / DEP-NX
    // ------------------------------------------------------------------------
    bool allCoreSec = (tel.onlineCores == 4u) &&
                      (tel.wpCoresMask == 0xFu) &&
                      (tel.nxeCoresMask == 0xFu) &&
                      (tel.smepCoresMask == 0xFu) &&
                      (tel.smapCoresMask == 0xFu) &&
                      (tel.umipCoresMask == 0xFu) &&
                      (tel.pceLockedCoresMask == 0xFu) &&
                      (tel.dr7CleanCoresMask == 0xFu) &&
                      (tel.ist123ArmedCoresMask == 0xFu);

    triggerRdpmcTrap();
    uint32_t rdpmcCode = g_lastExcCode;

    triggerSidtTrap();
    uint32_t sidtCode = g_lastExcCode;

    triggerInt3Trap();
    uint32_t int3Code = g_lastExcCode;

    void* nxPage = VirtualAlloc(nullptr, 4096u, MEM_COMMIT_RESERVE, PAGE_READWRITE_VAL);
    uint32_t nxCode = 0;
    uint64_t nxAccess = 0;
    uint64_t nxFaultVa = 0;
    if (nxPage) {
        *reinterpret_cast<volatile uint8_t*>(nxPage) = 0xC3u; // ret (non-executable RW page!)
        triggerDepNxExecTrap(nxPage);
        nxCode    = g_lastExcCode;
        nxAccess  = g_lastExcParam0;
        nxFaultVa = g_lastExcParam1;
        VirtualFree(nxPage, 0, MEM_RELEASE_VAL);
    }

    bool t4 = allCoreSec &&
              (rdpmcCode == micant::abi::MICA_STATUS_PRIVILEGED_INSTRUCTION) &&
              (sidtCode  == micant::abi::MICA_STATUS_PRIVILEGED_INSTRUCTION) &&
              (int3Code  == micant::abi::MICA_STATUS_BREAKPOINT) &&
              (nxCode    == micant::abi::MICA_STATUS_ACCESS_VIOLATION) &&
              (nxAccess  == 8ULL) &&
              (nxFaultVa == reinterpret_cast<uint64_t>(nxPage));

    printStr("[Test 4] 4-Core CPU Sec (0xF) + RDPMC/SIDT/INT3/DEP-NX Traps: ");
    printStr("PCE/DR7/IST="); printHex64(tel.pceLockedCoresMask);
    printStr("/"); printHex64(tel.dr7CleanCoresMask);
    printStr("/"); printHex64(tel.ist123ArmedCoresMask);
    printStr(" RDPMC="); printHex64(rdpmcCode);
    printStr(" SIDT="); printHex64(sidtCode);
    printStr(" BP="); printHex64(int3Code);
    printStr(" DEP(acc="); printU64(nxAccess); printStr(")="); printHex64(nxCode);
    printStr(t4 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t4) passed++;

    // ------------------------------------------------------------------------
    // TEST 5: Full SMP-Aware Ring-3 Hardware Exceptions Directly on AP Core 2!
    // ------------------------------------------------------------------------
    void* roPage = VirtualAlloc(nullptr, 4096u, MEM_COMMIT_RESERVE, PAGE_READWRITE_VAL);
    uint32_t oldProt = 0;
    if (roPage) {
        *reinterpret_cast<volatile uint32_t*>(roPage) = 0x12345678u;
        VirtualProtect(roPage, 4096u, PAGE_READONLY_VAL, &oldProt);
    }

    // Pin strictly to Physical AP Core 2 and stay continuously on AP Core 2 across all 3 exceptions!
    SetThreadAffinityMask(GetCurrentThread(), 1ULL << 2);
    Sleep(15u);

    uint32_t apCoreBefore = GetCurrentProcessorNumber();

    // Exception 1 on AP Core 2: #PF write to PAGE_READONLY
    uint32_t apPfCode = 0, apPfCore = 0xFFFFFFFFu;
    if (roPage) {
        triggerWriteFault(reinterpret_cast<uint64_t>(roPage));
        apPfCode = g_lastExcCode;
        apPfCore = g_lastExcCore;
    }

    // Exception 2 on AP Core 2: #DE integer divide-by-zero
    triggerDivZeroTrap();
    uint32_t apDeCode = g_lastExcCode;
    uint32_t apDeCore = g_lastExcCore;

    // Exception 3 on AP Core 2: #GP RDPMC (CR4.PCE == 0 enforced on AP Core 2!)
    triggerRdpmcTrap();
    uint32_t apGpCode = g_lastExcCode;
    uint32_t apGpCore = g_lastExcCore;

    uint32_t apCoreAfter = GetCurrentProcessorNumber();

    micant::abi::MicaBootHalSecTelemetry telAp{};
    QueryBootHalSecurityMica(&telAp);

    // Restore full 4-core affinity and free test page
    SetThreadAffinityMask(GetCurrentThread(), 0xFULL);
    Sleep(10u);
    if (roPage) VirtualFree(roPage, 0, MEM_RELEASE_VAL);

    bool t5 = (apCoreBefore == 2u) && (apCoreAfter == 2u) &&
              (apPfCode == micant::abi::MICA_STATUS_ACCESS_VIOLATION && apPfCore == 2u) &&
              (apDeCode == micant::abi::MICA_STATUS_INTEGER_DIVIDE_BY_ZERO && apDeCore == 2u) &&
              (apGpCode == micant::abi::MICA_STATUS_PRIVILEGED_INSTRUCTION && apGpCore == 2u) &&
              (telAp.apExceptionsDispatched >= 3u) &&
              (telAp.apExceptionsRecovered >= 3u);

    printStr("[Test 5] Physical AP Core 2 Ring-3 Exceptions (#PF/#DE/#GP): ");
    printStr("Core="); printU64(apCoreBefore); printStr("->"); printU64(apCoreAfter);
    printStr(" VehCores="); printU64(apPfCore); printStr("/"); printU64(apDeCore); printStr("/"); printU64(apGpCore);
    printStr(" ApExc="); printU64(telAp.apExceptionsDispatched); printStr("/"); printU64(telAp.apExceptionsRecovered);
    printStr(t5 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t5) passed++;

    // ------------------------------------------------------------------------
    // TEST 6: Hardware-Seeded RFC 8439 ChaCha20 CSPRNG (NtGenRandom 0xB4)
    // ------------------------------------------------------------------------
    uint8_t randA[128]{};
    uint8_t randB[128]{};
    int32_t r1 = GenRandomMica(randA, sizeof(randA));
    int32_t r2 = GenRandomMica(randB, sizeof(randB));
    bool diff = false;
    uint8_t seen[256]{};
    for (size_t i = 0; i < 128; ++i) {
        if (randA[i] != randB[i]) diff = true;
        seen[randA[i]] = 1u;
        seen[randB[i]] = 1u;
    }
    uint32_t uniqueBytes = 0u;
    for (size_t i = 0; i < 256; ++i) uniqueBytes += seen[i];

    micant::abi::MicaBootHalSecTelemetry telFinal{};
    QueryBootHalSecurityMica(&telFinal);

    bool t6 = (r1 != 0) && (r2 != 0) && diff && (uniqueBytes >= 100u) &&
              (telFinal.csprngBytesGenerated >= 256u);

    printStr("[Test 6] Hardware ChaCha20 CSPRNG (NtGenRandom 0xB4): ");
    printStr("UniqueBytes="); printU64(uniqueBytes);
    printStr("/256 TotalGen="); printU64(telFinal.csprngBytesGenerated);
    printStr(t6 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t6) passed++;

    // ------------------------------------------------------------------------
    // TEST 7: True High-Half Canonical NT Kernel (PML4[496] 0xFFFFF800'...) & Guarded Boot Stack
    // ------------------------------------------------------------------------
    constexpr uint64_t kHighHalfMin = 0xFFFFF80000000000ULL;
    bool t7 = (telFinal.kernelHighHalfActive == 1u) &&
              (telFinal.kernelImageBase >= kHighHalfMin) &&
              (telFinal.kernelActualRip >= kHighHalfMin) &&
              (telFinal.kernelActualRsp >= kHighHalfMin) &&
              (telFinal.idtBaseVa >= kHighHalfMin) &&
              (telFinal.kernelPhysBase != 0ULL && telFinal.kernelPhysBase < 0x0000008000000000ULL) &&
              (telFinal.bootCr3Phys != 0ULL && (telFinal.bootCr3Phys & 0xFFFULL) == 0ULL) &&
              (telFinal.bootStackGuardVa >= kHighHalfMin) &&
              (telFinal.bootStackGuardActive == 1u);

    printStr("[Test 7] High-Half Kernel (0xFFFFF800'...) & Guarded Boot Stack: ");
    printStr("RIP="); printHex64(telFinal.kernelActualRip);
    printStr(" RSP="); printHex64(telFinal.kernelActualRsp);
    printStr(" IDT="); printHex64(telFinal.idtBaseVa);
    printStr(" Guard="); printU64(telFinal.bootStackGuardActive);
    printStr(t7 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t7) passed++;

    // ------------------------------------------------------------------------
    // TEST 8: Clean-Room RFC 8032 Ed25519 Kernel Signature & TPM 2.0 Probe
    // ------------------------------------------------------------------------
    bool t8 = (telFinal.manifestSha256Matched == 1u) &&
              (telFinal.ed25519SigVerified == 1u);

    printStr("[Test 8] RFC 8032 Ed25519 Kernel Signature & TPM 2.0 Probe: ");
    printStr("ManifestSHA256="); printU64(telFinal.manifestSha256Matched);
    printStr(" Ed25519="); printU64(telFinal.ed25519SigVerified);
    printStr(" TPM2="); printU64(telFinal.tpm2Present);
    printStr("/PCR8="); printU64(telFinal.tpm2PcrExtended);
    printStr(t8 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t8) passed++;

    // ------------------------------------------------------------------------
    // TEST 9: Boot Configuration Data (BCD.ini) & Pre-ExitBootServices Boot-Start Hive/Drivers
    // ------------------------------------------------------------------------
    auto hasSubstr = [](const char* hay, const char* ned) noexcept -> bool {
        if (!hay || !ned) return false;
        for (size_t i = 0; hay[i]; ++i) {
            size_t j = 0;
            while (ned[j] && hay[i + j] == ned[j]) ++j;
            if (ned[j] == '\0') return true;
        }
        return false;
    };
    bool optsOk = hasSubstr(telFinal.bootLoadOptions, "/HIGHHALF") &&
                  hasSubstr(telFinal.bootLoadOptions, "/SIGNEDBOOT");
    bool t9 = (telFinal.bcdLoaded == 1u) &&
              optsOk &&
              (telFinal.bootHivePreloaded == 1u) &&
              (telFinal.bootHiveSize >= 4096u) &&
              (telFinal.bootDriversPreloaded == 3u);

    printStr("[Test 9] BCD.ini & Pre-ExitBootServices SYSTEM Hive + Boot Drivers: ");
    printStr("BCD="); printU64(telFinal.bcdLoaded);
    printStr(" Hive="); printU64(telFinal.bootHiveSize);
    printStr("B Drvs="); printU64(telFinal.bootDriversPreloaded);
    printStr("/3 Opts=\""); printStr(telFinal.bootLoadOptions); printStr("\"");
    printStr(t9 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t9) passed++;

    // ------------------------------------------------------------------------
    // TEST 10: UEFI Runtime Services SetVirtualAddressMap (PML4[502]) & Live Post-Boot GetTime()
    // ------------------------------------------------------------------------
    constexpr uint64_t kUefiRtMin = 0xFFFFFB0000000000ULL;
    bool t10 = (telFinal.uefiSetVirtualMapOk == 1u) &&
               (telFinal.uefiRuntimeRegionsMapped > 0u) &&
               (telFinal.uefiRuntimeServicesVa >= kUefiRtMin) &&
               (telFinal.uefiPostBootGetTimeOk == 1u) &&
               (telFinal.uefiRuntimeYear >= 2024u) &&
               (telFinal.uefiRuntimeMonth >= 1u && telFinal.uefiRuntimeMonth <= 12u) &&
               (telFinal.uefiRuntimeDay >= 1u && telFinal.uefiRuntimeDay <= 31u);

    printStr("[Test 10] UEFI Runtime SetVirtualAddressMap & Live Ring-0 GetTime(): ");
    printStr("SetVirt="); printU64(telFinal.uefiSetVirtualMapOk);
    printStr(" Regions="); printU64(telFinal.uefiRuntimeRegionsMapped);
    printStr(" VA="); printHex64(telFinal.uefiRuntimeServicesVa);
    printStr(" Date="); printU64(telFinal.uefiRuntimeYear);
    printStr("-"); printU64(telFinal.uefiRuntimeMonth);
    printStr("-"); printU64(telFinal.uefiRuntimeDay);
    printStr(t10 ? " -> PASS\r\n" : " -> FAIL\r\n");
    if (t10) passed++;

    if (hVeh) RemoveVectoredExceptionHandler(hVeh);

    printStr("-----------------------------------------------------------------\r\n");
    if (passed == 10u) {
        printStr("[PASS] Milestone 44 100% Clean-Room Boot, HAL & CPU Security Suite: 10/10 PASSED!\r\n");
        ExitProcess(0u);
    } else {
        printStr("[FAIL] Milestone 44 Suite failed: ");
        printU64(passed);
        printStr("/10 passed\r\n");
        ExitProcess(1u);
    }
}
