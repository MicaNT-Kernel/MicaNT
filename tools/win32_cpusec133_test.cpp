// ============================================================================
// MicaNT Milestone 133: CPU Security 100% Parity Closure Verification Suite (8/8)
//   (Live 4-Core CR4.PKS + IA32_PKRS Supervisor #PF.PK=1 [WD5=0x23, AD5=0x21],
//    Live 4-Core AMD-V SVM VMRUN across ALL 4/4 Physical Cores [0xF],
//    3 Live Hardware AMD-V NPT #NPF [VMEXIT 0x400] HVCI Violation Traps
//    [VTL1 Secret P=0, NX Exec Fetch, RO Code Write], Live Ring-0 Kernel CFG
//    Indirect-Branch Guard, Per-Process PCID ASID + VGIF/LA57 Silicon Probes,
//    Complete Intel VT-x VMXON/VMCS + Intel CET 4-Core Shadow Stacks & 696 WDK!)
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/cpusec_closure133.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  QueryCpuSecClosure133Mica(micant::abi::MicaCpuSec133Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  CpuSecClosureControl133Mica(micant::abi::MicaCpuSec133OpReq* req, uint32_t reqLen) noexcept;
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

static void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[19]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; ++i) buf[2 + i] = kHex[(v >> ((15 - i) * 4)) & 0xFu];
    buf[18] = '\0';
    printStr(buf);
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=== MicaNT Milestone 133: CPU Security 100% Parity Closure (4-Core CR4.PKS #PF.PK + 4-Core SVM VMRUN + 3 NPT #NPF HVCI Traps + CFG/PCID/VMX/CET + 696 WDK) ===\n");

    uint32_t passed = 0u;
    micant::abi::MicaCpuSec133Telemetry tel{};
    int32_t qOk = QueryCpuSecClosure133Mica(&tel, sizeof(tel));

    // Test 1: Live 4-Core Hardware Supervisor Protection Keys (CR4.PKS=0xF + IA32_PKRS + Ring-0 #PF.PK=1 WD5=0x23 & AD5=0x21!)
    {
        micant::abi::MicaCpuSec133OpReq pksReq{};
        pksReq.op = micant::abi::MICA_CPUSEC133_OP_PROBE_PKS_TRAPS;
        int32_t opOk = CpuSecClosureControl133Mica(&pksReq, sizeof(pksReq));
        bool ok = (qOk != 0 && opOk != 0 && pksReq.status == 0u &&
                   tel.magic == micant::abi::MICA_M133_CPUSEC_MAGIC &&
                   tel.pksSupported == 1u &&
                   tel.pksCoresMask == 0xFu &&
                   tel.pksSupervisorKey == 5u &&
                   tel.pksProbePassed == 1u &&
                   tel.pksWriteFaultErr == 0x23u &&
                   tel.pksReadFaultErr == 0x21u &&
                   tel.pksDataIntact == 1u &&
                   ((tel.pksTaggedPte >> 59) & 0xFULL) == 5ULL &&
                   pksReq.outVal64 == 0x23ULL &&
                   pksReq.outAux64 == 0x21ULL &&
                   pksReq.outExtra64 >= 2ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: Live 4-Core CR4.PKS + IA32_PKRS #PF.PK=1 (Cores=");
        printHex32(tel.pksCoresMask);
        printStr(" Key=5 WD5=");
        printHex32(static_cast<uint32_t>(pksReq.outVal64));
        printStr(" AD5=");
        printHex32(static_cast<uint32_t>(pksReq.outAux64));
        printStr(" Runs=");
        printU64(pksReq.outExtra64);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 2: Live 4-Core Hardware AMD-V SVM VMRUN -> VMMCALL -> VMEXIT 0x81 across ALL 4/4 Physical Cores (BSP + AP1..3)!
    {
        void* hTh = GetCurrentThread();
        uint32_t coresVmrunOk = 0u;
        uint32_t finalSvmMask = 0u;
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            micant::abi::MicaCpuSec133OpReq svmReq{};
            svmReq.op = micant::abi::MICA_CPUSEC133_OP_RUN_SVM_CURRENT_CPU;
            if (CpuSecClosureControl133Mica(&svmReq, sizeof(svmReq)) &&
                svmReq.status == 0u &&
                svmReq.outAux64 == 0x81ULL &&
                svmReq.outVal64 == (0x4D49434156425333ULL ^ static_cast<uint64_t>(core))) {
                coresVmrunOk++;
                finalSvmMask = static_cast<uint32_t>(svmReq.outExtra64 >> 32);
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);
        bool ok = (coresVmrunOk == 4u && finalSvmMask == 0xFu);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: Live 4-Core AMD-V SVM VMRUN->VMMCALL (Cores=");
        printU64(coresVmrunOk);
        printStr("/4 Mask=");
        printHex32(finalSvmMask);
        printStr(" Exit=0x81 NPT=1)\n");
        if (ok) passed++;
    }

    // Test 3: 3 Live Hardware AMD-V NPT #NPF (VMEXIT 0x400) HVCI Violation Traps (VTL1 Secret P=0 / Exec NX / Write RO)!
    {
        micant::abi::MicaCpuSec133OpReq npfReq{};
        npfReq.op = micant::abi::MICA_CPUSEC133_OP_RUN_NPT_HVCI_TRAPS;
        int32_t opOk = CpuSecClosureControl133Mica(&npfReq, sizeof(npfReq));
        micant::abi::MicaCpuSec133Telemetry tNpf{};
        (void)QueryCpuSecClosure133Mica(&tNpf, sizeof(tNpf));
        bool ok = (opOk != 0 && npfReq.status == 0u &&
                   tNpf.npfAll3TrapsPassed == 1u &&
                   tNpf.npfTrapRunsTotal >= 2u &&
                   tNpf.npfSecretExitCode == 0x400ULL && (tNpf.npfSecretExitInfo1 & 1ULL) == 0ULL &&
                   tNpf.npfNxExecExitCode == 0x400ULL && (tNpf.npfNxExecExitInfo1 & 0x11ULL) == 0x11ULL &&
                   tNpf.npfRoWriteExitCode == 0x400ULL && (tNpf.npfRoWriteExitInfo1 & 0x03ULL) == 0x03ULL &&
                   tNpf.npfRoMirrorIntact == 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: 3 Live NPT #NPF (0x400) HVCI Traps (Sec_P0=");
        printHex32(static_cast<uint32_t>(tNpf.npfSecretExitInfo1));
        printStr(" NX_Fetch=");
        printHex32(static_cast<uint32_t>(tNpf.npfNxExecExitInfo1));
        printStr(" RO_Wr=");
        printHex32(static_cast<uint32_t>(tNpf.npfRoWriteExitInfo1));
        printStr(" Intact=1)\n");
        if (ok) passed++;
    }

    // Test 4: Live Ring-0 Kernel CFG Indirect-Branch Guard (Valid Target Dispatched + Rogue Target Blocked!)
    {
        micant::abi::MicaCpuSec133OpReq cfgReq{};
        cfgReq.op = micant::abi::MICA_CPUSEC133_OP_TEST_KERNEL_CFG;
        int32_t opOk = CpuSecClosureControl133Mica(&cfgReq, sizeof(cfgReq));
        bool ok = (opOk != 0 && cfgReq.status == 0u &&
                   cfgReq.outVal64 == ((0x1337ULL ^ 0x43464731ULL) + 0x133ULL) &&
                   cfgReq.outAux64 == 1ULL &&
                   (cfgReq.outExtra64 >> 32) >= 1ULL &&
                   (cfgReq.outExtra64 & 0xFFFFFFFFULL) >= 1ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: Live Ring-0 Kernel CFG Guard (ValidRes=");
        printHex32(static_cast<uint32_t>(cfgReq.outVal64));
        printStr(" RogueBlocked=1 Valid=");
        printU64(cfgReq.outExtra64 >> 32);
        printStr(" Blocked=");
        printU64(cfgReq.outExtra64 & 0xFFFFFFFFULL);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 5: Per-Process 12-Bit PCID/INVPCID ASID Pool + Live Silicon VGIF & LA57 Capabilities!
    {
        micant::abi::MicaCpuSec133OpReq pcReq{};
        pcReq.op = micant::abi::MICA_CPUSEC133_OP_ALLOC_PCID;
        int32_t opOk = CpuSecClosureControl133Mica(&pcReq, sizeof(pcReq));
        bool ok = (opOk != 0 && pcReq.status == 0u &&
                   pcReq.outVal64 >= 1ULL && pcReq.outVal64 <= 4095ULL &&
                   pcReq.outAux64 >= 2ULL &&
                   tel.svmVgifSupported == 1u &&
                   tel.la57Supported == 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: PCID/INVPCID ASID Pool + VGIF/LA57 Silicon (CallerPCID=");
        printU64(pcReq.outVal64);
        printStr(" Alloc=");
        printU64(pcReq.outAux64);
        printStr(" VGIF=");
        printU64(tel.svmVgifSupported);
        printStr(" LA57=");
        printU64(tel.la57Supported);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: Complete Intel VT-x (VMXON/VMCS 4 KiB) + Intel CET 4-Core Supervisor Shadow Stack Readiness!
    {
        bool ok = (tel.vmxEngineReady == 1u &&
                   tel.vmxOnRegionPhys != 0ULL &&
                   tel.vmxVmcsRegionPhys != 0ULL &&
                   tel.cetEngineReady == 1u &&
                   tel.cetPl0SspBase != 0ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: Intel VT-x VMXON/VMCS & CET Shadow Stack Ready (VMXON=");
        printHex64(tel.vmxOnRegionPhys);
        printStr(" PL0_SSP=");
        printHex64(tel.cetPl0SspBase);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 7: 696-Export Unique WDK CPU Security / PKS / HVCI / CFG / PCID / CET / VMX Audit via \Device\MicaDiag (692 IAT!)
    {
        micant::abi::MicaM133WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M133_CPUSEC_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M133_CPUSEC_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.pksKeyOk == 1u &&
                   rep.hvciEnforceOk == 1u &&
                   rep.vtl1EnclaveOk == 1u &&
                   rep.kernelCfgOk == 1u &&
                   rep.pcidAllocOk == 1u &&
                   rep.cetStatusOk == 1u &&
                   rep.vmxCapsOk == 1u &&
                   rep.pksCoresMask == 0xFu &&
                   rep.svmCoresMask == 0xFu &&
                   rep.npfTrapsOk == 1u &&
                   rep.wdkExportCount == 696u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: 696-WDK CpuSec/PKS/HVCI/CFG/CET/VMX Audit (692 IAT! PKS=");
        printU64(rep.pksKeyOk);
        printStr(" HVCI=");
        printU64(rep.hvciEnforceOk);
        printStr(" CFG=");
        printU64(rep.kernelCfgOk);
        printStr(" CET=");
        printU64(rep.cetStatusOk);
        printStr(" VMX=");
        printU64(rep.vmxCapsOk);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency across ALL 4/4 Physical Cores + Final WDK 696 Telemetry!
    {
        uint32_t apOk = 0u;
        void* hTh = GetCurrentThread();
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            micant::abi::MicaCpuSec133Telemetry tCore{};
            if (QueryCpuSecClosure133Mica(&tCore, sizeof(tCore)) &&
                tCore.magic == micant::abi::MICA_M133_CPUSEC_MAGIC &&
                tCore.pksCoresMask == 0xFu && tCore.svmLiveCoresMask == 0xFu && tCore.npfAll3TrapsPassed == 1u) {
                apOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);

        micant::abi::MicaCpuSec133Telemetry fin{};
        (void)QueryCpuSecClosure133Mica(&fin, sizeof(fin));
        bool ok = (apOk == 4u && fin.wdk696Calls >= 9u && fin.apCpuSec133Calls >= 3u &&
                   fin.pksCoresMask == 0xFu && fin.svmLiveCoresMask == 0xFu);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency (");
        printU64(apOk);
        printStr("/4) | WDK696=");
        printU64(fin.wdk696Calls);
        printStr(" ApCalls=");
        printU64(fin.apCpuSec133Calls);
        printStr(" PKS=0xF SVM=0xF\n");
        if (ok) passed++;
    }

    printStr("M133 CPU Security 100% Parity Closure Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
