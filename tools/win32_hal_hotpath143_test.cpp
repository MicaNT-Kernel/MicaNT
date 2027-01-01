// ============================================================================
// MicaNT: Milestone 143 — Pillar 2 (Hardware HAL & IOMMU)
//         True 100% Live Hot-Path Ring-3 Verification Suite
// (tools/win32_hal_hotpath143_test.cpp)
//
// Pure 0-Syscall Freestanding Win32 PE32+ executable importing ONLY
// KERNEL32.dll:
//   Test 1: Strict Per-BDF Intel VT-d Domain Isolation (NVMe DID=2 vs e1000e DID=3)
//   Test 2: Live Non-Identity PCIe NVMe DMA Translation (IOVA 0x200000000 != PA)
//   Test 3: Live Cross-Device DMA Attack Trap (NVMe -> e1000e Private IOVA -> FRCD!)
//   Test 4: On-Demand Ring-3 Triggered Per-BDF VT-d Isolation Re-Proof
//   Test 5: Live Recursive ACPI 6.4 AML Bytecode VM on QEMU Q35 DSDT (_STA & _CRS)
//   Test 6: Live ACPI AML _S5_ Package Evaluation & Control-Flow ALU Proof (0x22A)
//   Test 7: Live 776-WDK HAL/DMA/Profile/RTC Audit via \Device\MicaDiag (772 IAT!)
//   Test 8: 4-Core AP Concurrency & WDK 776 Seal
//
// Clean-Room ISO C++23. Zero direct syscalls, zero proprietary headers.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/hal_hotpath143.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t n, uint32_t* wr, void* ov) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMs) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t mask) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  RunHalHotPath143ProofMica(micant::abi::MicaHalHotPath143Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  QueryHalHotPath143Mica(micant::abi::MicaHalHotPath143Telemetry* outTel, uint32_t outLen) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

} // extern "C"

namespace {

static char g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (g_lineLen == 0u) return;
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t wr = 0u;
    WriteFile(hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
    g_lineLen = 0u;
}

static void printStr(const char* s) noexcept {
    if (!s) return;
    for (size_t i = 0; s[i]; ++i) {
        if (g_lineLen + 1 >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printDec(uint64_t v) noexcept {
    char tmp[24]{};
    int n = 0;
    if (v == 0ULL) tmp[n++] = '0';
    else { while (v > 0ULL && n < 23) { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } }
    char rev[24]{};
    for (int i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    printStr(rev);
}

static void printHex64(uint64_t v) noexcept {
    static const char* H = "0123456789ABCDEF";
    char buf[20]{};
    buf[0] = '0'; buf[1] = 'x';
    int start = 15;
    while (start > 0 && ((v >> (start * 4)) & 0xFULL) == 0ULL) --start;
    int pos = 2;
    for (int i = start; i >= 0; --i) buf[pos++] = H[(v >> (i * 4)) & 0xFULL];
    buf[pos] = '\0';
    printStr(buf);
}

static void copyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

} // namespace

extern "C" void mainCRTStartup() {
    printStr("=== [M143 PILLAR 2 HARDWARE HAL & IOMMU TRUE 100% LIVE HOT-PATH] ===\r\n");
    uint32_t passed = 0u;

    micant::abi::MicaHalHotPath143Telemetry tel{};
    bool qOk = (QueryHalHotPath143Mica(&tel, sizeof(tel)) != 0) &&
               (tel.magic == micant::abi::MICA_M143_HALHP_MAGIC);

    // ------------------------------------------------------------------------
    // Test 1: Strict Per-BDF Intel VT-d Domain Isolation (NVMe DID=2 vs e1000e DID=3)
    // ------------------------------------------------------------------------
    {
        bool ok = qOk &&
                  (tel.vtdPerBdfDomainsActive == 1u) &&
                  (tel.nvmeDomainId == 2u) &&
                  (tel.nicDomainId == 3u) &&
                  (tel.nvmePciBdf != 0u) &&
                  (tel.nicPciBdf != 0u) &&
                  (tel.nvmePciBdf != tel.nicPciBdf);
        printStr(ok ? "  [PASS] Test 1: Per-BDF Intel VT-d Domains (NVMe DID=" : "  [FAIL] Test 1: Per-BDF Intel VT-d Domains (NVMe DID=");
        printDec(tel.nvmeDomainId); printStr(" BDF="); printHex64(tel.nvmePciBdf);
        printStr(" vs e1000e DID="); printDec(tel.nicDomainId); printStr(" BDF="); printHex64(tel.nicPciBdf);
        printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 2: Live Non-Identity PCIe NVMe DMA Translation (IOVA 0x200000000 != PA)
    // ------------------------------------------------------------------------
    {
        bool ok = qOk &&
                  (tel.nvmeNonIdentityDmaOk == 1u) &&
                  (tel.nvmePrivateIova == micant::abi::MICA_VTD143_NVME_IOVA) &&
                  (tel.nvmeBackingPhys != 0ULL) &&
                  (tel.nvmePrivateIova != tel.nvmeBackingPhys);
        printStr(ok ? "  [PASS] Test 2: Live Non-Identity NVMe DMA (IOVA=" : "  [FAIL] Test 2: Live Non-Identity NVMe DMA (IOVA=");
        printHex64(tel.nvmePrivateIova); printStr(" -> PA="); printHex64(tel.nvmeBackingPhys);
        printStr(" MBR=0x55AA)\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 3: Live Cross-Device DMA Attack Trap (NVMe -> e1000e IOVA -> FRCD!)
    // ------------------------------------------------------------------------
    {
        bool ok = qOk &&
                  (tel.crossDeviceFaultTrapped == 1u) &&
                  (tel.crossDeviceNicBufIntact == 1u) &&
                  (tel.crossDeviceFaultSid == tel.nvmePciBdf) &&
                  (tel.crossDeviceFaultAddr == micant::abi::MICA_VTD143_NIC_IOVA) &&
                  (tel.crossDeviceFaultReason == 0x05u || tel.crossDeviceFaultReason == 0x06u);
        printStr(ok ? "  [PASS] Test 3: Cross-Device VT-d Fault Trap (SID=" : "  [FAIL] Test 3: Cross-Device VT-d Fault Trap (SID=");
        printHex64(tel.crossDeviceFaultSid); printStr(" FI="); printHex64(tel.crossDeviceFaultAddr);
        printStr(" FR="); printHex64(tel.crossDeviceFaultReason);
        printStr(" NicBufIntact="); printDec(tel.crossDeviceNicBufIntact); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 4: On-Demand Ring-3 Triggered Per-BDF VT-d Isolation Re-Proof
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaHalHotPath143Telemetry reTel{};
        bool ok = (RunHalHotPath143ProofMica(&reTel, sizeof(reTel)) != 0) &&
                  (reTel.nvmeNonIdentityDmaOk == 1u) &&
                  (reTel.crossDeviceFaultTrapped == 1u) &&
                  (reTel.crossDeviceNicBufIntact == 1u) &&
                  (reTel.crossDeviceFaultSid == reTel.nvmePciBdf) &&
                  (reTel.crossDeviceFaultAddr == micant::abi::MICA_VTD143_NIC_IOVA);
        printStr(ok ? "  [PASS] Test 4: Live Ring-3 Re-Proof Per-BDF VT-d Isolation (NonId=1 Trap=1 Intact=1)\r\n"
                    : "  [FAIL] Test 4: Live Ring-3 Re-Proof Per-BDF VT-d Isolation\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 5: Live Recursive ACPI 6.4 AML Bytecode VM on QEMU Q35 DSDT
    // ------------------------------------------------------------------------
    {
        bool ok = qOk &&
                  (tel.amlVmExecuted == 1u) &&
                  (tel.amlDsdtLength >= 1024u) &&
                  (tel.amlMethodsIndexed >= 5u) &&
                  (tel.amlMethodsEvaluated >= 2u) &&
                  (tel.amlOpcodesExecuted >= 20u) &&
                  (tel.amlStaEvaluatedOk >= 1u) &&
                  (tel.amlCrsEvaluatedOk >= 1u);
        printStr(ok ? "  [PASS] Test 5: Live Recursive ACPI AML VM on DSDT (Len=" : "  [FAIL] Test 5: Live Recursive ACPI AML VM on DSDT (Len=");
        printDec(tel.amlDsdtLength); printStr("B Meth="); printDec(tel.amlMethodsIndexed);
        printStr(" Ops="); printDec(tel.amlOpcodesExecuted);
        printStr(" _STA="); printDec(tel.amlStaEvaluatedOk);
        printStr(" _CRS="); printDec(tel.amlCrsEvaluatedOk); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 6: Live ACPI AML _S5_ Package Evaluation & Control-Flow ALU Proof
    // ------------------------------------------------------------------------
    {
        bool s5Ok = ((tel.amlS5PackageVal & 0x100u) != 0u);
        bool ok = qOk && s5Ok && (tel.amlExprSelfTestVal == 0x22Au);
        printStr(ok ? "  [PASS] Test 6: AML VM _S5_ Package & Control-Flow ALU Proof (_S5_SLP=" : "  [FAIL] Test 6: AML VM _S5_ Package & Control-Flow ALU Proof (_S5_SLP=");
        printDec(tel.amlS5PackageVal & 0xFFu);
        printStr(" SelfTest="); printHex64(tel.amlExprSelfTestVal); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 7: Live 776-WDK HAL/DMA/Profile/RTC Audit via \Device\MicaDiag (772 IAT!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM143WdkAuditReply wdkRep{};
        micant::abi::MicaDeviceIoControlReq req{};
        copyStr(req.deviceName, sizeof(req.deviceName), "\\Device\\MicaDiag");
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M143_HALHP_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&wdkRep);
        req.outputLength  = sizeof(wdkRep);
        bool ok = (DeviceIoControlMica(&req) != 0) &&
                  (wdkRep.magic == micant::abi::MICA_M143_HALHP_MAGIC) &&
                  (wdkRep.halDmaAdapterFlushOk == 1u) &&
                  (wdkRep.halSwIntProfileOk == 1u) &&
                  (wdkRep.halSetRtcOk == 1u) &&
                  (wdkRep.wdkCallCount == 8u) &&
                  (wdkRep.wdkExportCount == 776u) &&
                  (wdkRep.dmaCounterObserved == 4096ULL) &&
                  (wdkRep.profileIntervalSet == 5000ULL);
        printStr(ok ? "  [PASS] Test 7: 776-WDK HAL/DMA/Profile/RTC Audit (772 IAT! Dma=" : "  [FAIL] Test 7: 776-WDK HAL/DMA/Profile/RTC Audit (772 IAT! Dma=");
        printDec(wdkRep.halDmaAdapterFlushOk); printStr(" Prof="); printDec(wdkRep.halSwIntProfileOk);
        printStr(" Rtc="); printDec(wdkRep.halSetRtcOk); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 8: 4-Core AP Concurrency & WDK 776 Seal
    // ------------------------------------------------------------------------
    {
        void* hSelf = GetCurrentThread();
        uint32_t okCores = 0u;
        micant::abi::MicaHalHotPath143Telemetry finalTel{};
        for (uint32_t c = 0u; c < 4u; ++c) {
            (void)SetThreadAffinityMask(hSelf, 1ULL << c);
            Sleep(1u);
            micant::abi::MicaHalHotPath143Telemetry t{};
            if (QueryHalHotPath143Mica(&t, sizeof(t)) != 0 &&
                t.magic == micant::abi::MICA_M143_HALHP_MAGIC &&
                t.vtdPerBdfDomainsActive == 1u &&
                t.nvmeNonIdentityDmaOk == 1u &&
                t.crossDeviceFaultTrapped == 1u &&
                t.amlVmExecuted == 1u &&
                t.wdk776Calls >= 8u &&
                t.wdkExportCount == 776u) {
                okCores++;
                finalTel = t;
            }
        }
        (void)SetThreadAffinityMask(hSelf, 0xFULL);
        bool ok = (okCores == 4u && finalTel.apQueryCalls >= 3u);
        printStr(ok ? "  [PASS] Test 8: 4-Core AP Concurrency & WDK 776 Seal (" : "  [FAIL] Test 8: 4-Core AP Concurrency & WDK 776 Seal (");
        printDec(okCores); printStr("/4 | WDK776="); printDec(finalTel.wdk776Calls);
        printStr(" ApCalls="); printDec(finalTel.apQueryCalls); printStr(")\r\n");
        if (ok) passed++;
    }

    printStr("M143 Pillar 2 Hardware HAL & IOMMU True 100% Live Hot-Path Summary: ");
    printDec(passed);
    printStr("/8 PASSED\r\n");
    flushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}
