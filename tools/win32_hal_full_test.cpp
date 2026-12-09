/**
 * @file win32_hal_full_test.cpp
 * @brief Authentic 0-Syscall Native Win32 100% Clean-Room Windows NT x64 HAL
 *        Verification Suite (Milestone 45).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Full ACPI 2.0 Platform HAL (FADT ACPI_ENABLE SCI_EN=1, Routed SCI
 *           Vector 0x35, Advancing 3.579545 MHz PM-Timer, DSDT _S5, MADT CPUs/IOAPIC/ISOs).
 *   Test 2: Unified PCI / PCIe ECAM Bus Enumeration, 32/64-bit BAR Decoding &
 *           Hardware PCI Capability Lists (PM 0x01, MSI 0x05, PCIe 0x10, MSI-X 0x11).
 *   Test 3: Triple-Source Calibrated Clocks (100 MHz HPET, 3.579545 MHz PM-Timer,
 *           5 ms HPET-Calibrated TSC, PIT-Calibrated LAPIC) & KeStallExecutionProcessor.
 *   Test 4: Authentic HalQueryRealTimeClock (MicaTimeFields UTC Calendar + NT FILETIME
 *           consistency against zero-syscall KUSER_SHARED_DATA GetSystemTimeAsFileTime).
 *   Test 5: Multi-I/O APIC GSI Routing & Boot-Time HAL DMA Adapter Common Buffers
 *           (< 4 GiB) + 4-Level CR3 Scatter-Gather List Zero-Leak Verification.
 *   Test 6: Live Ring-0 .sys Driver (\Device\MicaDiag MICA_IOCTL_DIAG_HAL_AUDIT):
 *           HalGetBusDataByOffset PCI Scan, KeQueryPerformanceCounter +
 *           KeStallExecutionProcessor(5000 us), & MmMapIoSpace/MmUnmapIoSpace(HPET).
 *   Test 7: Live Ring-0 .sys Driver Contiguous < 4 GiB HalAllocateCommonBuffer
 *           (8 KiB pattern write/readback + High-Half VA) + HalFreeCommonBuffer Zero-Leak.
 *   Test 8: Live Ring-0 .sys Driver Dynamic IoConnectInterrupt (0x50..0x5F) ->
 *           Hardware Local APIC Self-IPI (HalRequestIpi) -> Live .sys ISR x2 at
 *           Hardware CR8 DIRQL 5 -> IoDisconnectInterrupt Zero-Leak Verification.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/boot_hal_sec.hpp"
#include "micant/shared/abi/hal_full.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*   GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) void    GetSystemTimeAsFileTime(micant::abi::MicaFileTime* lpFt) noexcept;
__declspec(dllimport) int32_t QueryHalTelemetryMica(micant::abi::MicaHalFullTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) void    ExitProcess(uint32_t uExitCode) noexcept;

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
    if (v == 0) {
        buf[i++] = '0';
    } else {
        char rev[24];
        int n = 0;
        while (v > 0 && n < 22) {
            rev[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        while (n > 0) buf[i++] = rev[--n];
    }
    buf[i] = '\0';
    printStr(buf);
}

static void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    int out = 2;
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint8_t nib = static_cast<uint8_t>((v >> shift) & 0xFu);
        if (nib != 0 || started || shift == 0) {
            started = true;
            buf[out++] = kHex[nib];
        }
    }
    buf[out] = '\0';
    printStr(buf);
}

static void copyAscii(char* dst, const char* src, size_t cap) noexcept {
    size_t i = 0;
    while (src[i] && i + 1 < cap) {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=================================================================\r\n");
    printStr(" MicaNT Milestone 45: 100% Clean-Room NT x64 HAL Test (0-Syscall)\r\n");
    printStr("=================================================================\r\n");

    uint32_t passed = 0u;
    const uint32_t total = 8u;

    micant::abi::MicaHalFullTelemetry tel{};
    int32_t qOk = QueryHalTelemetryMica(&tel);

    // ------------------------------------------------------------------------
    // Test 1: Full ACPI 2.0 Platform HAL (FADT SCI_EN, SCI 0x35, PM-Timer, DSDT _S5, MADT)
    // ------------------------------------------------------------------------
    bool t1 = (qOk != 0) &&
              (tel.acpiRevision >= 2u) &&
              (tel.acpiTableCount >= 4u) &&
              (tel.acpiModeEnabled == 1u) &&
              (tel.sciVector == 0x35u) &&
              (tel.sciRouted == 1u) &&
              (tel.pm1aCntPort != 0u) &&
              (tel.pmTimerPort != 0u) &&
              (tel.pmTimerDelta > 0u) &&
              (tel.hasDsdt == 1u) &&
              (tel.hasS5 == 1u) &&
              (tel.madtCpuCount == 4u) &&
              (tel.madtIoApicCount >= 1u) &&
              (tel.madtIsoCount >= 1u);
    printStr(t1 ? "[PASS] Test 1: ACPI 2.0 Platform HAL | Rev=" : "[FAIL] Test 1: ACPI 2.0 Platform HAL | Rev=");
    printU64(tel.acpiRevision);
    printStr(" Tables="); printU64(tel.acpiTableCount);
    printStr(" Mode="); printU64(tel.acpiModeEnabled);
    printStr(" SCI="); printU64(tel.sciIrq);
    printStr("->"); printHex64(tel.sciVector);
    printStr("(Routed="); printU64(tel.sciRouted);
    printStr(") PM_d="); printU64(tel.pmTimerDelta);
    printStr(" DSDT="); printU64(tel.hasDsdt);
    printStr(" S5="); printU64(tel.hasS5);
    printStr(" CPUs="); printU64(tel.madtCpuCount);
    printStr(" IOAPIC="); printU64(tel.madtIoApicCount);
    printStr(" ISOs="); printU64(tel.madtIsoCount);
    printStr(" BGRT="); printU64(tel.hasBgrt);
    printStr(" WAET="); printU64(tel.hasWaet);
    printStr("\r\n");
    if (t1) passed++;

    // ------------------------------------------------------------------------
    // Test 2: PCI / PCIe ECAM Bus Enumeration, BAR Decoding & Capability Lists
    // ------------------------------------------------------------------------
    uint32_t barDevices = 0u;
    uint32_t snapCount = (tel.pciDeviceCount < micant::abi::MICA_HAL_MAX_PCI_SNAPSHOT)
                         ? tel.pciDeviceCount : micant::abi::MICA_HAL_MAX_PCI_SNAPSHOT;
    for (uint32_t i = 0; i < snapCount; ++i) {
        bool hasBar = false;
        for (uint32_t b = 0; b < 6u; ++b) {
            if (tel.pciDevices[i].bars[b] != 0ULL) hasBar = true;
        }
        if (hasBar) barDevices++;
    }
    bool hostBridgeOk = (snapCount > 0u) &&
                        (tel.pciDevices[0].vendorId != 0u && tel.pciDevices[0].vendorId != 0xFFFFu);
    bool t2 = (qOk != 0) &&
              (tel.pciDeviceCount >= 5u) &&
              hostBridgeOk &&
              (barDevices >= 2u) &&
              (tel.pciMsiCapCount >= 1u) &&
              (tel.pciMsixCapCount >= 1u);
    printStr(t2 ? "[PASS] Test 2: PCI/PCIe Bus HAL | Devs=" : "[FAIL] Test 2: PCI/PCIe Bus HAL | Devs=");
    printU64(tel.pciDeviceCount);
    printStr(tel.pciUsesEcam ? " (ECAM)" : " (Type1)");
    printStr(" Host="); printHex64(tel.pciDevices[0].vendorId);
    printStr(":"); printHex64(tel.pciDevices[0].deviceId);
    printStr(" BARDevs="); printU64(barDevices);
    printStr(" Caps(PM="); printU64(tel.pciPmCapCount);
    printStr(",MSI="); printU64(tel.pciMsiCapCount);
    printStr(",PCIe="); printU64(tel.pciPcieCapCount);
    printStr(",MSIX="); printU64(tel.pciMsixCapCount);
    printStr(")\r\n");
    if (t2) passed++;

    // ------------------------------------------------------------------------
    // Test 3: Triple-Source Calibrated Clocks & Precision KeStallExecutionProcessor
    // ------------------------------------------------------------------------
    bool t3 = (qOk != 0) &&
              (tel.hpetFreqHz == 100000000ULL) &&
              (tel.pmTimerFreqHz == 3579545ULL) &&
              (tel.tscCalibratedHz >= 500000000ULL) &&
              (tel.lapicCalibratedHz >= 10000000ULL) &&
              (tel.stallRequestedUs == 2000u) &&
              (tel.stallMeasuredUs >= 1500u && tel.stallMeasuredUs <= 50000u);
    printStr(t3 ? "[PASS] Test 3: Calibrated Clocks & Stall | HPET=" : "[FAIL] Test 3: Calibrated Clocks & Stall | HPET=");
    printU64(tel.hpetFreqHz / 1000000ULL);
    printStr("MHz PM="); printU64(tel.pmTimerFreqHz);
    printStr("Hz TSC="); printU64(tel.tscCalibratedHz / 1000000ULL);
    printStr("MHz LAPIC="); printU64(tel.lapicCalibratedHz / 1000000ULL);
    printStr("MHz InvTSC="); printU64(tel.hasInvariantTsc);
    printStr(" TscDln="); printU64(tel.hasTscDeadline);
    printStr(" Stall="); printU64(tel.stallMeasuredUs);
    printStr("/"); printU64(tel.stallRequestedUs);
    printStr("us\r\n");
    if (t3) passed++;

    // ------------------------------------------------------------------------
    // Test 4: Authentic HalQueryRealTimeClock (MicaTimeFields UTC + FILETIME Sync)
    // ------------------------------------------------------------------------
    micant::abi::MicaFileTime kusdFt{};
    GetSystemTimeAsFileTime(&kusdFt);
    uint64_t kusd100ns = (static_cast<uint64_t>(kusdFt.dwHighDateTime) << 32) | kusdFt.dwLowDateTime;
    uint64_t ftDiff = (tel.rtcFileTime100ns >= kusd100ns)
                      ? (tel.rtcFileTime100ns - kusd100ns)
                      : (kusd100ns - tel.rtcFileTime100ns);
    bool t4 = (qOk != 0) &&
              (tel.rtcTime.year >= 2024u && tel.rtcTime.year <= 2099u) &&
              (tel.rtcTime.month >= 1u && tel.rtcTime.month <= 12u) &&
              (tel.rtcTime.day >= 1u && tel.rtcTime.day <= 31u) &&
              (tel.rtcTime.hour < 24u && tel.rtcTime.minute < 60u && tel.rtcTime.second < 60u) &&
              (tel.rtcTime.weekday <= 6u) &&
              (tel.rtcFileTime100ns > 130000000000000000ULL) &&
              (ftDiff <= 50000000ULL); // Within 5 seconds of KUSER_SHARED_DATA!
    printStr(t4 ? "[PASS] Test 4: HalQueryRealTimeClock | UTC=" : "[FAIL] Test 4: HalQueryRealTimeClock | UTC=");
    printU64(tel.rtcTime.year); printStr("-");
    printU64(tel.rtcTime.month); printStr("-");
    printU64(tel.rtcTime.day); printStr(" ");
    printU64(tel.rtcTime.hour); printStr(":");
    printU64(tel.rtcTime.minute); printStr(":");
    printU64(tel.rtcTime.second);
    printStr(" DOW="); printU64(tel.rtcTime.weekday);
    printStr(" FT_DiffMs="); printU64(ftDiff / 10000ULL);
    printStr("\r\n");
    if (t4) passed++;

    // ------------------------------------------------------------------------
    // Test 5: Multi-I/O APIC & Boot-Time HAL DMA Common Buffer / Scatter-Gather Zero-Leak
    // ------------------------------------------------------------------------
    bool t5 = (qOk != 0) &&
              (tel.ioApicOnlineCount >= 1u) &&
              (tel.totalGsiCapacity >= 24u) &&
              (tel.dmaCommonAllocs >= 1u) &&
              (tel.dmaCommonAllocs == tel.dmaCommonFrees) &&
              (tel.dmaActiveCommonBufs == 0u) &&
              (tel.dmaActiveBytes == 0ULL) &&
              (tel.dmaSgBuilds >= 1u) &&
              (tel.dmaSgMaxElements >= 1u);
    printStr(t5 ? "[PASS] Test 5: Multi-IOAPIC & Boot DMA/SG | IOAPIC=" : "[FAIL] Test 5: Multi-IOAPIC & Boot DMA/SG | IOAPIC=");
    printU64(tel.ioApicOnlineCount);
    printStr(" GSIs="); printU64(tel.totalGsiCapacity);
    printStr(" DMA="); printU64(tel.dmaCommonAllocs);
    printStr("/"); printU64(tel.dmaCommonFrees);
    printStr("(Active="); printU64(tel.dmaActiveCommonBufs);
    printStr(") SG="); printU64(tel.dmaSgBuilds);
    printStr("(MaxEl="); printU64(tel.dmaSgMaxElements);
    printStr(")\r\n");
    if (t5) passed++;

    // ------------------------------------------------------------------------
    // Invoke Live Ring-0 .sys Driver (\Device\MicaDiag MICA_IOCTL_DIAG_HAL_AUDIT)
    // ------------------------------------------------------------------------
    micant::abi::MicaHalAuditReply audit{};
    micant::abi::MicaDeviceIoControlReq req{};
    copyAscii(req.deviceName, "\\Device\\MicaDiag", sizeof(req.deviceName));
    req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_HAL_AUDIT;
    req.outputPtr     = reinterpret_cast<uint64_t>(&audit);
    req.outputLength  = sizeof(audit);
    int32_t ioctlOk = DeviceIoControlMica(&req);

    // ------------------------------------------------------------------------
    // Test 6: Live .sys Driver PCI Config, HPET QPC/Stall(5ms), & MmMapIoSpace(HPET)
    // ------------------------------------------------------------------------
    bool t6 = (ioctlOk != 0) &&
              (audit.magic == 0x48414C35u) &&
              (audit.pciVendor00 != 0u && audit.pciVendor00 != 0xFFFFu) &&
              (audit.pciDevicesFound >= 4u) &&
              (audit.qpcFrequency == 100000000ULL) &&
              (audit.qpcDelta >= 400000ULL) &&
              (audit.stallMeasuredUs >= 4000u && audit.stallMeasuredUs <= 60000u) &&
              (audit.mmioMapOk == 1u) &&
              (audit.mmioHpetGcapLow != 0u && audit.mmioHpetGcapLow != 0xFFFFFFFFu);
    printStr(t6 ? "[PASS] Test 6: Ring-0 .sys PCI/QPC/Stall/MMIO | PCI=" : "[FAIL] Test 6: Ring-0 .sys PCI/QPC/Stall/MMIO | PCI=");
    printU64(audit.pciDevicesFound);
    printStr(" ("); printHex64(audit.pciVendor00); printStr(":"); printHex64(audit.pciDevice00);
    printStr(") Stall5ms="); printU64(audit.stallMeasuredUs);
    printStr("us HPET_GCAP="); printHex64(audit.mmioHpetGcapLow);
    printStr(" MapOk="); printU64(audit.mmioMapOk);
    printStr("\r\n");
    if (t6) passed++;

    // ------------------------------------------------------------------------
    // Test 7: Live .sys Driver Contiguous < 4 GiB HalAllocateCommonBuffer & Free
    // ------------------------------------------------------------------------
    bool t7 = (ioctlOk != 0) &&
              (audit.magic == 0x48414C35u) &&
              (audit.dmaPhysAddr != 0ULL && audit.dmaPhysAddr < 0x100000000ULL) &&
              ((audit.dmaVirtAddr & 0xFFFFF80000000000ULL) == 0xFFFFF80000000000ULL) &&
              (audit.dmaReadbackOk == 1u);
    printStr(t7 ? "[PASS] Test 7: Ring-0 .sys HAL DMA CommonBuf | Phys=" : "[FAIL] Test 7: Ring-0 .sys HAL DMA CommonBuf | Phys=");
    printHex64(audit.dmaPhysAddr);
    printStr(" VA="); printHex64(audit.dmaVirtAddr);
    printStr(" 8KiB_Readback="); printU64(audit.dmaReadbackOk);
    printStr("\r\n");
    if (t7) passed++;

    // ------------------------------------------------------------------------
    // Test 8: Live .sys Driver Dynamic IoConnectInterrupt -> LAPIC Self-IPI -> ISR @ CR8 DIRQL 5 -> Disconnect
    // ------------------------------------------------------------------------
    micant::abi::MicaHalFullTelemetry postTel{};
    int32_t qPostOk = QueryHalTelemetryMica(&postTel);
    bool t8 = (ioctlOk != 0) &&
              (qPostOk != 0) &&
              (audit.dynVector >= 0x50u && audit.dynVector < 0x60u) &&
              (audit.dynIsrFiredCount == 2u) &&
              (audit.dynIsrObservedIrql == 5u) &&
              (audit.dynDisconnectOk == 1u) &&
              (postTel.dynVectorsAllocated >= 1u) &&
              (postTel.dynVectorsAllocated == postTel.dynVectorsFreed) &&
              (postTel.dynActiveVectors == 0u) &&
              (postTel.dynIsrFiresTotal >= 2u) &&
              (postTel.lastDynIrql == 5u) &&
              (postTel.dmaCommonAllocs == postTel.dmaCommonFrees) &&
              (postTel.dmaActiveCommonBufs == 0u);
    printStr(t8 ? "[PASS] Test 8: Ring-0 .sys Dynamic KINTERRUPT | Vec=" : "[FAIL] Test 8: Ring-0 .sys Dynamic KINTERRUPT | Vec=");
    printHex64(audit.dynVector);
    printStr(" Fired="); printU64(audit.dynIsrFiredCount);
    printStr(" CR8_DIRQL="); printU64(audit.dynIsrObservedIrql);
    printStr(" Disconn="); printU64(audit.dynDisconnectOk);
    printStr(" DynPool="); printU64(postTel.dynVectorsAllocated);
    printStr("/"); printU64(postTel.dynVectorsFreed);
    printStr("(Active="); printU64(postTel.dynActiveVectors);
    printStr(") DmaActive="); printU64(postTel.dmaActiveCommonBufs);
    printStr("\r\n");
    if (t8) passed++;

    printStr("=================================================================\r\n");
    printStr(" HAL FULL RESULT: ");
    printU64(passed); printStr("/"); printU64(total);
    printStr(passed == total ? " PASSED (100% CLEAN-ROOM NT x64 HAL VERIFIED!)\r\n"
                             : " PASSED (FAILURES DETECTED)\r\n");
    printStr("=================================================================\r\n");
    flushLine();
    ExitProcess(passed == total ? 0u : 1u);
}
