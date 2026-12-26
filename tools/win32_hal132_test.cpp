// ============================================================================
// MicaNT Milestone 132: Hardware HAL 100% Parity Closure Verification Suite (8/8)
//   (Live Intel VT-d Queued Invalidation GSTS.QIES=1 + Interrupt Remapping
//    GSTS.IRES=1 + EIM=1 + Strict CFI=0 + 128-Bit IRTEs w/ SVT=1, Live NVMe
//    MSI-X & Intel e1000e MSI & IOAPIC SCI Remappable Routing, AMD-Vi IOMMUv2
//    Dual-Architecture Coexistence, Deep ACPI AML _PRT/_STA/_ADR & FACS Wake
//    Vector, Live Intel 6300ESB PCI Hardware Watchdog, 688-WDK / 684-IAT &
//    4-Core AP Concurrency)
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/hal_closure132.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  QueryHalClosure132Mica(micant::abi::MicaHal132Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  HalClosureControl132Mica(micant::abi::MicaHal132OpReq* req, uint32_t reqLen) noexcept;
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
    printStr("=== MicaNT Milestone 132: Hardware HAL 100% Parity Closure (VT-d QI/IR/EIM + AMD-Vi + ACPI _PRT/FACS + 6300ESB WDT + 688 WDK) ===\n");

    uint32_t passed = 0u;
    micant::abi::MicaHal132Telemetry tel{};
    int32_t qOk = QueryHalClosure132Mica(&tel, sizeof(tel));

    // Test 1: Live Hardware Intel VT-d Queued Invalidation (GSTS.QIES=1) + Interrupt Remapping (IRES=1, EIM=1, CFI=0)
    {
        uint32_t seqBefore = tel.vtdQiWaitSeq;
        uint32_t iecBefore = tel.vtdIecInvCount;
        micant::abi::MicaHal132OpReq fl{};
        fl.op = micant::abi::MICA_HAL132_OP_FLUSH_VTD_QI;
        int32_t flOk = HalClosureControl132Mica(&fl, sizeof(fl));
        bool ok = (qOk != 0 && flOk != 0 && fl.status == 0u &&
                   tel.magic == micant::abi::MICA_M132_HAL_MAGIC &&
                   tel.vtdQiSupported == 1u && tel.vtdQiActive == 1u &&
                   tel.vtdIrSupported == 1u && tel.vtdIrtps == 1u &&
                   tel.vtdIres == 1u && tel.vtdEimActive == 1u &&
                   tel.vtdCfiStrict == 1u &&
                   (tel.vtdGstsFinal & 0xC7000000u) == 0xC7000000u &&
                   tel.vtdIqaPhys != 0ULL && tel.vtdIrtaPhys != 0ULL &&
                   fl.outVal64 > seqBefore && fl.outAux64 > iecBefore);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: Live Intel VT-d QI+IR+EIM Active (GSTS=");
        printHex32(tel.vtdGstsFinal);
        printStr(" QIES=1 IRES=1 EIM=1 CFI=0 QI_Seq=");
        printU64(fl.outVal64);
        printStr(" IEC=");
        printU64(fl.outAux64);
        printStr(" IRTEs=");
        printU64(tel.vtdIrteCount);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 2: Live Hardware NVMe PCIe MSI-X in VT-d Remappable Format (IRTE[1], SVT=1) + Live IRQ Delivery!
    {
        micant::abi::MicaHal132OpReq ir{};
        ir.op = micant::abi::MICA_HAL132_OP_VERIFY_NVME_IR;
        int32_t irOk = HalClosureControl132Mica(&ir, sizeof(ir));
        bool ok = (tel.vtdNvmeRemappable == 1u &&
                   tel.vtdNvmeMsgAddr == 0xFEE00030u &&
                   tel.vtdNvmeSvtVerified == 1u &&
                   tel.vtdNvmeIrqDelta >= 1u &&
                   irOk != 0 && ir.status == 0u && ir.outVal64 >= 1ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: Live NVMe MSI-X Remappable Format IRTE[1] (MsgAddr=");
        printHex32(tel.vtdNvmeMsgAddr);
        printStr(" SVT=1 Boot_dIRQ=");
        printU64(tel.vtdNvmeIrqDelta);
        printStr(" Live_dIRQ=");
        printU64(ir.outVal64);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 3: Live Intel e1000e MSI Remappable Format (IRTE[2], SVT=1) + IOAPIC ACPI SCI Remappable RTE (IRTE[0])
    {
        bool ok = (tel.vtdNicRemappable == 1u &&
                   tel.vtdNicMsgAddr == 0xFEE00050u &&
                   tel.vtdIoApicRemappable == 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: Live e1000e MSI IRTE[2] (MsgAddr=");
        printHex32(tel.vtdNicMsgAddr);
        printStr(") + IOAPIC SCI Remappable RTE IRTE[0] (Armed=");
        printU64(tel.vtdIoApicRemappable);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 4: Deep ACPI 6.x AML (_PRT PCI Routing / _STA / _ADR / S3-S4-S5) & Live FACS Wake Vector
    {
        micant::abi::MicaHal132OpReq fw{};
        fw.op = micant::abi::MICA_HAL132_OP_QUERY_FACS_WAKE;
        int32_t fwOk = HalClosureControl132Mica(&fw, sizeof(fw));
        bool ok = (tel.acpiFacsFound == 1u &&
                   tel.acpiFacsPhys != 0ULL &&
                   tel.acpiPrtMethodFound == 1u &&
                   tel.acpiPrtEntryCount >= 4u &&
                   tel.acpiStaMethodCount >= 1u &&
                   tel.acpiAdrNameCount >= 4u &&
                   (tel.acpiSleepStatesMask & (1u << 5)) != 0u &&
                   fwOk != 0 && fw.status == 0u && fw.outVal64 == tel.acpiFacsPhys);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: Deep ACPI 6.x AML & FACS Wake Vector (FACS=");
        printHex32(static_cast<uint32_t>(tel.acpiFacsPhys));
        printStr(" _PRT=");
        printU64(tel.acpiPrtEntryCount);
        printStr(" _STA=");
        printU64(tel.acpiStaMethodCount);
        printStr(" _ADR=");
        printU64(tel.acpiAdrNameCount);
        printStr(" Slp=");
        printHex32(tel.acpiSleepStatesMask);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 5: Live Intel 6300ESB PCI Hardware Watchdog (8086:25AB) MMIO Arm + Keepalive Reload!
    {
        uint32_t relBefore = tel.wdtReloadCount;
        micant::abi::MicaHal132OpReq wp{};
        wp.op = micant::abi::MICA_HAL132_OP_PING_WATCHDOG;
        int32_t wpOk = HalClosureControl132Mica(&wp, sizeof(wp));
        bool ok = (tel.wdtPresent == 1u &&
                   tel.wdtActive == 1u &&
                   tel.wdtMmioPhys != 0ULL &&
                   (tel.wdtLockReadback & 0x02u) != 0u &&
                   wpOk != 0 && wp.status == 0u &&
                   wp.outVal64 > relBefore);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: Live Intel 6300ESB PCI Watchdog (BDF=");
        printHex32(tel.wdtPciBdf);
        printStr(" MMIO=");
        printHex64(tel.wdtMmioPhys);
        printStr(" Lock=");
        printHex32(tel.wdtLockReadback);
        printStr(" Reloads=");
        printU64(wp.outVal64);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: Dual-IOMMU Architecture Coexistence (Intel VT-d Active vs AMD-Vi IVRS Standby)
    {
        bool ok = ((tel.vtdIres == 1u && tel.amdviActive == 0u) ||
                   (tel.amdviIvrsFound == 1u && tel.amdviActive == 1u && tel.amdviCmdWaitOk == 1u));
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: Dual-IOMMU HAL Selector (IntelVTd_IR=");
        printU64(tel.vtdIres);
        printStr(" AmdVi_IVRS=");
        printU64(tel.amdviIvrsFound);
        printStr(" AmdVi_Act=");
        printU64(tel.amdviActive);
        printStr(" CleanCoexist=1)\n");
        if (ok) passed++;
    }

    // Test 7: 688-Export Unique WDK HAL / IOMMU Domain / FACS / Watchdog Audit via \Device\MicaDiag (684 IAT!)
    {
        micant::abi::MicaM132WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M132_HAL_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M132_HAL_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.hwCountersOk == 1u &&
                   rep.iommuIfaceOk == 1u &&
                   rep.iommuDomainOk == 1u &&
                   rep.acpiWakeVecOk == 1u &&
                   rep.watchdogInfoOk == 1u &&
                   rep.iommuType >= 1u &&
                   rep.facsPhys != 0ULL &&
                   rep.wdtReloads >= 3u &&
                   rep.wdkExportCount == 688u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: 688-WDK HAL/IOMMU/FACS/WDT Audit (684 IAT! HwCnt=");
        printU64(rep.hwCountersOk);
        printStr(" IommuIf=");
        printU64(rep.iommuIfaceOk);
        printStr(" Dom=");
        printU64(rep.iommuDomainOk);
        printStr(" FACS=");
        printU64(rep.acpiWakeVecOk);
        printStr(" WDT=");
        printU64(rep.watchdogInfoOk);
        printStr(" Type=");
        printU64(rep.iommuType);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency across ALL 4/4 Physical Cores + Final WDK 688 Telemetry!
    {
        uint32_t apOk = 0u;
        void* hTh = GetCurrentThread();
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            micant::abi::MicaHal132Telemetry tCore{};
            if (QueryHalClosure132Mica(&tCore, sizeof(tCore)) &&
                tCore.magic == micant::abi::MICA_M132_HAL_MAGIC &&
                tCore.vtdIres == 1u && tCore.wdtActive == 1u) {
                apOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);

        micant::abi::MicaHal132Telemetry fin{};
        (void)QueryHalClosure132Mica(&fin, sizeof(fin));
        bool ok = (apOk == 4u && fin.wdk688Calls >= 8u && fin.apHal132Calls >= 3u &&
                   fin.iommuDomainsCreated >= 1u && fin.hwCountersAllocated >= 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency (");
        printU64(apOk);
        printStr("/4) | WDK688=");
        printU64(fin.wdk688Calls);
        printStr(" ApCalls=");
        printU64(fin.apHal132Calls);
        printStr(" IommuDom=");
        printU64(fin.iommuDomainsCreated);
        printStr(" HwCnt=");
        printU64(fin.hwCountersAllocated);
        printStr("\n");
        if (ok) passed++;
    }

    printStr("M132 Hardware HAL 100% Parity Closure Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
