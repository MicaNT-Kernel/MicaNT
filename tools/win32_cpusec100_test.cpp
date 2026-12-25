// ============================================================================
// MicaNT Milestone 130: Deep CPU Security 100% Parity Verification Suite (8/8)
//   (True Minimal-Trampoline .kvacode/.kvadata KVA Shadow, Live Ring-3 #PF
//    Unmapped Kernel Proof, Live Hardware PKU PTE[62:59]+WRPKRU #PF.PK=1,
//    Live AMD-V SVM VMRUN->VMMCALL->VMEXIT 0x81 + NPT HVCI W^X, Intel EPT,
//    Per-Process Speculation Policy, 672-WDK / 668-IAT & 4-Core AP Concurrency)
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/cpusec_hardening130.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t MEM_COMMIT_RESERVE      = 0x00003000u;
static constexpr uint32_t MEM_RELEASE_VAL         = 0x00008000u;
static constexpr uint32_t PAGE_READWRITE_VAL      = 0x00000004u;
static constexpr int32_t  EXCEPTION_CONTINUE_EXEC = -1;
static constexpr int32_t  EXCEPTION_CONTINUE_SRCH = 0;

struct ExceptionPointers {
    micant::abi::MicaExceptionRecord* exceptionRecord;
    micant::abi::MicaContext64*       contextRecord;
};

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* addr, size_t size, uint32_t allocType, uint32_t protect) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* addr, size_t size, uint32_t freeType) noexcept;
__declspec(dllimport) void*    AddVectoredExceptionHandler(uint32_t first, void* handler) noexcept;
__declspec(dllimport) uint32_t RemoveVectoredExceptionHandler(void* handle) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  QueryCpuSecHardening130Mica(micant::abi::MicaCpuSec130Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  CpuSecControl130Mica(micant::abi::MicaCpuSec130OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;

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
    char buf[11];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    buf[10] = '\0';
    printStr(buf);
}

static void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; ++i) buf[2 + i] = kHex[(v >> ((15 - i) * 4)) & 0xFULL];
    buf[18] = '\0';
    printStr(buf);
}

// ============================================================================
// Ring-3 VEH Harness + Hardware PKU (RDPKRU / WRPKRU) Probes
// ============================================================================
static volatile uint64_t g_resumeRip   = 0ULL;
static volatile uint32_t g_lastExcCode = 0u;
static volatile uint32_t g_lastExcVec  = 0u;
static volatile uint64_t g_lastExcErr  = 0xFFFFFFFFULL;
static volatile uint64_t g_lastExcCr2  = 0ULL;

static int32_t CpuSec130Veh(ExceptionPointers* ep) noexcept {
    if (!ep || !ep->exceptionRecord || !ep->contextRecord || g_resumeRip == 0ULL) {
        return EXCEPTION_CONTINUE_SRCH;
    }
    g_lastExcCode = ep->exceptionRecord->exceptionCode;
    g_lastExcVec  = ep->contextRecord->vector;
    g_lastExcErr  = ep->contextRecord->errorCode;
    g_lastExcCr2  = ep->contextRecord->faultCr2;
    uint64_t dst  = g_resumeRip;
    g_resumeRip   = 0ULL;
    ep->contextRecord->rip = dst;
    return EXCEPTION_CONTINUE_EXEC;
}

static void clearTrap() noexcept {
    g_lastExcCode = 0u;
    g_lastExcVec  = 0u;
    g_lastExcErr  = 0xFFFFFFFFULL;
    g_lastExcCr2  = 0ULL;
}

static inline uint32_t ring3Rdpkru() noexcept {
    uint32_t eax = 0u, edx = 0u;
    __asm__ __volatile__("xorl %%ecx, %%ecx; rdpkru" : "=a"(eax), "=d"(edx) : : "ecx");
    return eax;
}

static inline void ring3Wrpkru(uint32_t val) noexcept {
    __asm__ __volatile__("xorl %%ecx, %%ecx; xorl %%edx, %%edx; wrpkru" : : "a"(val) : "ecx", "edx", "memory");
}

__attribute__((noinline)) static uint64_t probeReadVa(uint64_t va) noexcept {
    clearTrap();
    uint64_t out = 0ULL;
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %[res]\n\t"
        "movq (%[addr]), %[val]\n\t"
        "1:\n\t"
        : [res] "=m"(g_resumeRip), [val] "+r"(out)
        : [addr] "r"(va)
        : "rax", "memory"
    );
    g_resumeRip = 0ULL;
    return out;
}

__attribute__((noinline)) static void probeWriteVa(uint64_t va, uint64_t val) noexcept {
    clearTrap();
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %[res]\n\t"
        "movq %[v], (%[addr])\n\t"
        "1:\n\t"
        : [res] "=m"(g_resumeRip)
        : [addr] "r"(va), [v] "r"(val)
        : "rax", "memory"
    );
    g_resumeRip = 0ULL;
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=== MicaNT Milestone 130: Deep CPU Security 100% Parity (Minimal .kvacode KVA + PKU #PF.PK + Live AMD-V SVM VMRUN/NPT HVCI + 672 WDK) ===\n");

    uint32_t passed = 0u;
    micant::abi::MicaCpuSec130Telemetry tel{};
    int32_t qOk = QueryCpuSecHardening130Mica(&tel, sizeof(tel));

    void* vehH = AddVectoredExceptionHandler(1u, reinterpret_cast<void*>(&CpuSec130Veh));

    // Test 1: True Minimal-Trampoline .kvacode / .kvadata KVA Shadow Audit
    {
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_M130_CPUSEC_MAGIC &&
                   tel.kvaMinimalShadowActive == 1u &&
                   tel.kvaCodePages >= 1u &&
                   tel.kvaDataPages >= 1u &&
                   tel.userUnmappedKernelPages >= 1000u &&
                   tel.probeTextUnmappedInUser == 1u &&
                   tel.probeMzUnmappedInUser == 1u &&
                   tel.probeRdataUnmappedInUser == 1u &&
                   tel.probeKvaCodeMappedInUser == 1u &&
                   tel.kptiEntriesTotal > 0ULL &&
                   tel.kptiExitsTotal > 0ULL &&
                   tel.rsbStuffsTotal > 0ULL &&
                   tel.verwTotalExecutions > 0ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: True Minimal-Trampoline .kvacode KVA Shadow (.kvacode=");
        printU64(tel.kvaCodePages);
        printStr("p .kvadata=");
        printU64(tel.kvaDataPages);
        printStr("p Unmapped=");
        printU64(tel.userUnmappedKernelPages);
        printStr("/");
        printU64(tel.kernelTotalImagePages);
        printStr("p StaticPTs=");
        printU64(tel.staticShadowPtsUsed);
        printStr(" TextUnmap=");
        printU64(tel.probeTextUnmappedInUser);
        printStr(" MzUnmap=");
        printU64(tel.probeMzUnmappedInUser);
        printStr(" RdataUnmap=");
        printU64(tel.probeRdataUnmappedInUser);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 2: Live Ring-3 Hardware KPTI Fault Proof against ntoskrnl.exe .text AND MZ Header (P=0 NOT PRESENT!)
    {
        (void)probeReadVa(tel.probeTextVa);
        bool textFaultOk = (g_lastExcVec == 0x0Eu &&
                            g_lastExcCode == micant::abi::MICA_STATUS_ACCESS_VIOLATION &&
                            (g_lastExcErr & 1ULL) == 0ULL && // P=0 NOT PRESENT in userCr3!
                            g_lastExcCr2 == tel.probeTextVa);
        uint64_t textErr = g_lastExcErr;

        (void)probeReadVa(tel.probeMzHeaderVa);
        bool mzFaultOk = (g_lastExcVec == 0x0Eu &&
                          g_lastExcCode == micant::abi::MICA_STATUS_ACCESS_VIOLATION &&
                          (g_lastExcErr & 1ULL) == 0ULL && // P=0 NOT PRESENT in userCr3!
                          g_lastExcCr2 == tel.probeMzHeaderVa);
        uint64_t mzErr = g_lastExcErr;

        bool ok = (vehH != nullptr && textFaultOk && mzFaultOk);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: Live Ring-3 #PF Proof on ntoskrnl.exe .text (Err=");
        printHex32(static_cast<uint32_t>(textErr));
        printStr(" P=0) & MZ Header (Err=");
        printHex32(static_cast<uint32_t>(mzErr));
        printStr(" P=0) via VEH!\n");
        if (ok) passed++;
    }

    // Test 3: Live Hardware PKU (CR4.PKE + PTE[62:59]=3 + WRPKRU WD/AD -> Real Hardware #PF PK=1 Bit 5!)
    {
        void* pkuPage = VirtualAlloc(nullptr, 4096u, MEM_COMMIT_RESERVE, PAGE_READWRITE_VAL);
        bool ok = false;
        uint64_t taggedPte = 0ULL;
        uint64_t wdErr = 0ULL, adErr = 0ULL;
        uint64_t readUnderWd = 0ULL, readAfterRestore = 0ULL;
        if (pkuPage) {
            uint64_t pageVa = reinterpret_cast<uint64_t>(pkuPage);
            *reinterpret_cast<volatile uint64_t*>(pkuPage) = 0x4D494341504B5531ULL;

            micant::abi::MicaCpuSec130OpReq setReq{};
            setReq.op       = micant::abi::MICA_CPUSEC130_OP_SET_PKEY;
            setReq.targetVa = pageVa;
            setReq.param1   = 3u; // Hardware PKEY = 3 (PTE bits [62:59] = 3)
            setReq.param2   = 1u;
            int32_t setOk   = CpuSecControl130Mica(&setReq, sizeof(setReq));

            micant::abi::MicaCpuSec130OpReq qryReq{};
            qryReq.op       = micant::abi::MICA_CPUSEC130_OP_QUERY_PKEY;
            qryReq.targetVa = pageVa;
            int32_t qryOk   = CpuSecControl130Mica(&qryReq, sizeof(qryReq));
            taggedPte       = qryReq.outVal64;

            uint32_t savedPkru = ring3Rdpkru();

            // Arm WD3 = 1 (bit 7 = 0x80): Reads MUST SUCCEED, Writes MUST #PF with PK=1 (0x20) + W=1 (0x02) + P=1 (0x01) + U=1 (0x04)!
            ring3Wrpkru(0x00000080u);
            readUnderWd = probeReadVa(pageVa);
            bool rdWdOk = (g_lastExcVec == 0u && readUnderWd == 0x4D494341504B5531ULL);

            probeWriteVa(pageVa, 0xDEADBEEFCAFEBABEULL);
            wdErr = g_lastExcErr;
            bool wrWdTrapOk = (g_lastExcVec == 0x0Eu && (wdErr & 0x27ULL) == 0x27ULL && g_lastExcCr2 == pageVa);

            // Arm AD3 = 1 (bit 6 = 0x40): Even Reads MUST #PF with PK=1 (0x20) + P=1 (0x01) + U=1 (0x04)!
            ring3Wrpkru(0x00000040u);
            (void)probeReadVa(pageVa);
            adErr = g_lastExcErr;
            bool rdAdTrapOk = (g_lastExcVec == 0x0Eu && (adErr & 0x25ULL) == 0x25ULL && g_lastExcCr2 == pageVa);

            // Restore PKRU = 0 -> Writes & Reads succeed again!
            ring3Wrpkru(savedPkru);
            probeWriteVa(pageVa, 0x4D494341504B5539ULL);
            bool wrRestoreOk = (g_lastExcVec == 0u);
            readAfterRestore = probeReadVa(pageVa);
            bool rdRestoreOk = (g_lastExcVec == 0u && readAfterRestore == 0x4D494341504B5539ULL);

            // Cleanly clear PKEY back to 0 and free page (0 PFN leak!)
            setReq.param1 = 0u;
            (void)CpuSecControl130Mica(&setReq, sizeof(setReq));
            (void)VirtualFree(pkuPage, 0u, MEM_RELEASE_VAL);

            ok = (tel.pkeCoresMask == 0xFu && setOk != 0 && qryOk != 0 && qryReq.outAux64 == 3ULL &&
                  rdWdOk && wrWdTrapOk && rdAdTrapOk && wrRestoreOk && rdRestoreOk);
        }
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: Live Hardware PKU PTE[62:59]=3 (PTE=");
        printHex64(taggedPte);
        printStr(" WD3_#PF=");
        printHex32(static_cast<uint32_t>(wdErr));
        printStr(" AD3_#PF=");
        printHex32(static_cast<uint32_t>(adErr));
        printStr(" PK=1 Enforced!)\n");
        if (ok) passed++;
    }

    // Test 4: Live Hardware Virtualization — AMD-V SVM (EFER.SVME + VMCB + NPT + Live VMRUN -> VMMCALL -> VMEXIT 0x81!)
    {
        micant::abi::MicaCpuSec130OpReq hcReq{};
        hcReq.op     = micant::abi::MICA_CPUSEC130_OP_INVOKE_VBS_HYPERCALL;
        hcReq.param1 = 0x130u;
        int32_t hcOk = CpuSecControl130Mica(&hcReq, sizeof(hcReq));

        bool ok = (tel.svmSupported == 1u &&
                   tel.svmEnabled == 1u &&
                   tel.svmNptActive == 1u &&
                   tel.svmLiveVmrunPassed == 1u &&
                   tel.svmLastExitCode == micant::abi::MICA_SVM_VMEXIT_VMMCALL &&
                   tel.svmLastGuestRax == micant::abi::MICA_SVM_VBS_MAGIC_RAX &&
                   tel.svmGuestRipAfter > tel.svmGuestRipBefore &&
                   hcOk != 0 &&
                   hcReq.status == 0u &&
                   hcReq.outVal64 == micant::abi::MICA_SVM_VBS_MAGIC_RAX &&
                   hcReq.outAux64 == micant::abi::MICA_SVM_VMEXIT_VMMCALL &&
                   hcReq.param2 >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: Live AMD-V SVM Hardware VMRUN -> VMMCALL -> VMEXIT=");
        printHex32(static_cast<uint32_t>(hcReq.outAux64));
        printStr(" GuestRAX=");
        printHex64(hcReq.outVal64);
        printStr(" (NPT=");
        printU64(tel.svmNptActive);
        printStr(" Runs=");
        printU64(hcReq.param2);
        printStr(" Rev=");
        printU64(tel.svmRevision);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 5: VTL1 HVCI (Hypervisor-Protected Code Integrity) W^X + Intel EPT Foundation Audit
    {
        constexpr uint32_t kNeedHvl = micant::abi::MICA_HVL_FEAT_AMD_SVM |
                                      micant::abi::MICA_HVL_FEAT_AMD_NPT |
                                      micant::abi::MICA_HVL_FEAT_LIVE_VMRUN |
                                      micant::abi::MICA_HVL_FEAT_INTEL_EPT |
                                      micant::abi::MICA_HVL_FEAT_VTL1_HVCI_WX |
                                      micant::abi::MICA_HVL_FEAT_MINIMAL_KPTI |
                                      micant::abi::MICA_HVL_FEAT_HARDWARE_PKU;
        bool ok = (tel.hvciActive == 1u &&
                   tel.hvciNptWxVerified == 1u &&
                   tel.hvciRwxKernelPages == 0u &&
                   tel.hvciRwxDriverPages == 0u &&
                   tel.eptBuilderReady == 1u &&
                   tel.eptTablePhys != 0ULL &&
                   (tel.hvlFeatureMask & kNeedHvl) == kNeedHvl);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: VTL1 HVCI W^X Active (NPT_WX=1 RWX_K=0 RWX_Drv=0 EPT_Phys=");
        printHex64(tel.eptTablePhys);
        printStr(" HvlFeat=");
        printHex32(tel.hvlFeatureMask);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: Per-Process Windows NT Speculation Control Policy + Live VERW & 32-Deep RSB Execution Counters
    {
        uint64_t verwBefore = tel.verwTotalExecutions;
        uint64_t rsbBefore  = tel.rsbStuffsTotal;
        constexpr uint32_t kPol = micant::abi::MICA_SPEC_POLICY_SSBD_ENABLED |
                                  micant::abi::MICA_SPEC_POLICY_IBRS_ENABLED |
                                  micant::abi::MICA_SPEC_POLICY_STIBP_ENABLED |
                                  micant::abi::MICA_SPEC_POLICY_KVA_SHADOW_STRICT |
                                  micant::abi::MICA_SPEC_POLICY_VERW_MD_CLEAR;
        micant::abi::MicaCpuSec130OpReq polReq{};
        polReq.op     = micant::abi::MICA_CPUSEC130_OP_SET_SPEC_POLICY;
        polReq.param1 = kPol;
        int32_t spOk  = CpuSecControl130Mica(&polReq, sizeof(polReq));

        micant::abi::MicaCpuSec130Telemetry tel2{};
        int32_t q2Ok = QueryCpuSecHardening130Mica(&tel2, sizeof(tel2));

        bool ok = (spOk != 0 && q2Ok != 0 &&
                   polReq.outAux64 == kPol &&
                   tel2.callerSpecPolicyFlags == kPol &&
                   tel2.specPolicyUpdatesTotal >= 1u &&
                   tel2.verwTotalExecutions > verwBefore &&
                   tel2.rsbStuffsTotal > rsbBefore);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: Per-Process Speculation Policy=");
        printHex32(tel2.callerSpecPolicyFlags);
        printStr(" | Live VERW=");
        printU64(tel2.verwTotalExecutions);
        printStr(" RSB32=");
        printU64(tel2.rsbStuffsTotal);
        printStr(" (Advancing!)\n");
        if (ok) passed++;
    }

    // Test 7: 672-Export Unique WDK Deep Security / VBS / HVCI Audit via \Device\MicaDiag (668 IAT!)
    {
        micant::abi::MicaM130WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M130_CPUSEC_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M130_CPUSEC_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.specCtrlInfoOk == 1u &&
                   rep.flushTbOk == 1u &&
                   rep.protectDriverSecOk == 1u &&
                   rep.codeIntegrityOk == 1u &&
                   rep.hvlConnectionOk == 1u &&
                   rep.hvlHypercallOk == 1u &&
                   rep.hvlHypercallResult == micant::abi::MICA_SVM_VBS_MAGIC_RAX &&
                   rep.wdkExportCount == 672u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: 672-WDK Security/VBS/HVCI Audit (668 IAT! Spec=");
        printU64(rep.specCtrlInfoOk);
        printStr(" FlushTB=");
        printU64(rep.flushTbOk);
        printStr(" ProtSec=");
        printU64(rep.protectDriverSecOk);
        printStr(" CI=");
        printU64(rep.codeIntegrityOk);
        printStr(" HvlConn=");
        printU64(rep.hvlConnectionOk);
        printStr(" HvlCall=");
        printU64(rep.hvlHypercallOk);
        printStr(" MitMask=");
        printHex32(rep.mitigationsMask);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency — Minimal KVA Shadow + PKU + QueryCpuSec130 across ALL 4/4 Cores!
    {
        uint32_t apOk = 0u;
        void* hTh = GetCurrentThread();
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            uint32_t cur = GetCurrentProcessorNumber();
            micant::abi::MicaCpuSec130Telemetry apTel{};
            int32_t okQ = QueryCpuSecHardening130Mica(&apTel, sizeof(apTel));
            uint32_t pk = ring3Rdpkru();
            ring3Wrpkru(0x0000000Cu); // Test live WRPKRU/RDPKRU on this core!
            uint32_t rb = ring3Rdpkru();
            ring3Wrpkru(pk);
            if (cur == core && okQ != 0 && apTel.kvaMinimalShadowActive == 1u &&
                apTel.probeTextUnmappedInUser == 1u && rb == 0x0000000Cu) {
                apOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0x0FULL);
        Sleep(10u);

        micant::abi::MicaCpuSec130Telemetry finalTel{};
        (void)QueryCpuSecHardening130Mica(&finalTel, sizeof(finalTel));
        bool ok = (apOk == 4u &&
                   finalTel.wdk672Calls >= 8u &&
                   finalTel.apCpuSec130Calls >= 3u &&
                   finalTel.hvciProtectedSections >= 1u &&
                   finalTel.tlbFullFlushesTotal >= 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency (");
        printU64(apOk);
        printStr("/4) | WDK672=");
        printU64(finalTel.wdk672Calls);
        printStr(" ApCalls=");
        printU64(finalTel.apCpuSec130Calls);
        printStr(" ProtSecs=");
        printU64(finalTel.hvciProtectedSections);
        printStr(" TbFlush=");
        printU64(finalTel.tlbFullFlushesTotal);
        printStr("\n");
        if (ok) passed++;
    }

    if (vehH) (void)RemoveVectoredExceptionHandler(vehH);

    printStr("M130 CPU Security 100% Parity Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}
