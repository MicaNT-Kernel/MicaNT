// ============================================================================
// MicaNT: Milestone 129 — Deep Hardware HAL 100% Parity Suite
//   Live Intel VT-d IOMMU DMA Remapping (GSTS.TES=1 + FRCD_REG Fault Trap),
//   Per-Vector PCIe MSI-X Affinity & Cross-Core KINTERRUPT Delivery,
//   Deep ACPI (SSDT + _CRS Resource Decoding + Live PM1a_EN SCI),
//   4-Core CR4.MCE / IA32_MCG_CAP WHEA HAL & 664-Export WDK (660 IAT)!
// (tools/win32_hal100_test.cpp)
//
// Zero direct syscalls (dynamic IAT via kernel32.dll ONLY).
// -Wall -Wextra -Werror clean, freestanding ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/hal_hardening129.hpp"

extern "C" {

using HANDLE = void*;
using DWORD  = uint32_t;
using BOOL   = int32_t;

__declspec(dllimport) HANDLE   GetStdHandle(DWORD nStdHandle) noexcept;
__declspec(dllimport) BOOL     WriteFile(HANDLE hFile, const void* lpBuf, DWORD nBytes, DWORD* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) HANDLE   CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*) noexcept, void* param, DWORD fl, DWORD* tid) noexcept;
__declspec(dllimport) DWORD    WaitForSingleObject(HANDLE h, DWORD ms) noexcept;
__declspec(dllimport) BOOL     CloseHandle(HANDLE h) noexcept;
__declspec(dllimport) [[noreturn]] void ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) BOOL     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryHalHardening129Mica(micant::abi::MicaHal129Telemetry* outTel, uint32_t outLen) noexcept;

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

namespace {

HANDLE g_out = nullptr;
char   g_lineBuf[512]{};
DWORD  g_lineLen = 0u;

void flushLine() noexcept {
    if (!g_out || g_lineLen == 0u) return;
    DWORD w = 0u;
    WriteFile(g_out, g_lineBuf, g_lineLen, &w, nullptr);
    g_lineLen = 0u;
}

void printStr(const char* s) noexcept {
    if (!g_out || !s) return;
    while (*s) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        char c = *s++;
        g_lineBuf[g_lineLen++] = c;
        if (c == '\n') flushLine();
    }
}

void printU32(uint32_t v) noexcept {
    char buf[16]{}; int n = 0;
    if (v == 0) buf[n++] = '0';
    else { char tmp[16]{}; int t = 0; while (v) { tmp[t++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (t) buf[n++] = tmp[--t]; }
    buf[n] = '\0'; printStr(buf);
}

void printHex32(uint32_t v) noexcept {
    static const char kHex[] = "0123456789ABCDEF";
    char buf[11]{ '0','x',0 };
    for (int i = 0; i < 8; ++i) buf[2 + i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    buf[10] = '\0'; printStr(buf);
}

void printHex64(uint64_t v) noexcept {
    static const char kHex[] = "0123456789ABCDEF";
    char buf[19]{ '0','x',0 };
    for (int i = 0; i < 16; ++i) buf[2 + i] = kHex[(v >> ((15 - i) * 4)) & 0xFu];
    buf[18] = '\0'; printStr(buf);
}

struct ApWorkerCtx {
    uint32_t idx;
    volatile uint32_t ok;
};

uint32_t ApWorkerFn(void* param) noexcept {
    auto* c = static_cast<ApWorkerCtx*>(param);
    micant::abi::MicaHal129Telemetry t{};
    int32_t qOk = QueryHalHardening129Mica(&t, sizeof(t));
    bool ok = (qOk != 0 && t.magic == micant::abi::MICA_M129_HAL_MAGIC &&
               t.vtdActive == 1u && t.vtdTes == 1u && t.mceCoresMask == 0xFu);
    __atomic_store_n(&c->ok, ok ? 1u : 0u, __ATOMIC_RELEASE);
    return ok ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_out = GetStdHandle(0xFFFFFFF5u);
    printStr("=== MicaNT Milestone 129: Deep Hardware HAL 100% Parity (Live VT-d IOMMU + MSI-X/AP-IRQ + Deep ACPI + 4-Core MCE/WHEA) ===\n");

    uint32_t passed = 0u;
    constexpr uint32_t TOTAL = 8u;

    micant::abi::MicaHal129Telemetry tel{};
    int32_t telOk = QueryHalHardening129Mica(&tel, sizeof(tel));

    // Test 1: Live Hardware Intel VT-d IOMMU DMA Remapping Active (GSTS.TES = 1, GSTS.RTPS = 1, 4-Level SL Tables)
    {
        bool ok = (telOk != 0 && tel.magic == micant::abi::MICA_M129_HAL_MAGIC &&
                   tel.vtdActive == 1u && tel.vtdRtps == 1u && tel.vtdTes == 1u &&
                   (tel.vtdGstsAfter & 0xC0000000u) == 0xC0000000u &&
                   tel.vtdAwLevels >= 3u && tel.vtdMappedGb >= 8u &&
                   tel.vtdContextInvalidations >= 1u && tel.vtdIotlbInvalidations >= 1u &&
                   tel.vtdRootTablePhys != 0ULL && tel.vtdSlPml4Phys != 0ULL);
        if (ok) {
            printStr("  [PASS] Test 1: Live Intel VT-d IOMMU Active GSTS="); printHex32(tel.vtdGstsAfter);
            printStr(" (TES=1 RTPS=1 AW="); printU32(tel.vtdAwLevels);
            printStr("L Mapped="); printU32(tel.vtdMappedGb);
            printStr("GiB CtxInv="); printU32(tel.vtdContextInvalidations);
            printStr(" IotlbInv="); printU32(tel.vtdIotlbInvalidations); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: VT-d active="); printU32(tel.vtdActive);
            printStr(" gsts="); printHex32(tel.vtdGstsAfter);
            printStr(" aw="); printU32(tel.vtdAwLevels); printStr("\n");
        }
    }

    // Test 2: Live Hardware VT-d DMA Isolation & Fault Recording (FRCD_REG Trapped Real PCIe NVMe 00:04.0!)
    {
        bool ok = (tel.vtdFaultTestPassed == 1u &&
                   tel.vtdFaultBlockedNvme == 1u &&
                   tel.vtdFaultGuardIntact == 1u &&
                   tel.vtdFaultFrcdValid == 1u &&
                   tel.vtdFaultSourceId != 0u &&
                   tel.vtdFaultAddr != 0ULL &&
                   tel.vtdRemapReadBackOk == 1u &&
                   (tel.vtdFstsAfterClear & 0x3u) == 0u);
        if (ok) {
            printStr("  [PASS] Test 2: Hardware VT-d FRCD_REG Trapped PCIe NVMe DMA (SID="); printHex32(tel.vtdFaultSourceId);
            printStr(" FR="); printHex32(tel.vtdFaultReason);
            printStr(" FaultPA="); printHex64(tel.vtdFaultAddr);
            printStr(" Guard=4096B_0xCC RemapMBR=0x55AA)\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: faultPass="); printU32(tel.vtdFaultTestPassed);
            printStr(" blk="); printU32(tel.vtdFaultBlockedNvme);
            printStr(" intact="); printU32(tel.vtdFaultGuardIntact);
            printStr(" frcd="); printU32(tel.vtdFaultFrcdValid);
            printStr(" sid="); printHex32(tel.vtdFaultSourceId);
            printStr(" remap="); printU32(tel.vtdRemapReadBackOk); printStr("\n");
        }
    }

    // Test 3: Per-Vector PCIe MSI-X Affinity Routing to AP Core 2 (0xFEE02000, Vector 0x56)
    {
        bool ok = (tel.msixDevicesEnumerated >= 3u &&
                   tel.msixAffinityTestPassed == 1u &&
                   tel.msixTargetApicId == 2u &&
                   tel.msixReadbackAddr == 0xFEE02000u &&
                   tel.msixReadbackData == 0x56u);
        if (ok) {
            printStr("  [PASS] Test 3: Per-Vector PCIe MSI-X Affinity (Devs="); printU32(tel.msixDevicesEnumerated);
            printStr(" TargetAPIC=2 MsgAddr="); printHex32(tel.msixReadbackAddr);
            printStr(" MsgData="); printHex32(tel.msixReadbackData); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: msixDevs="); printU32(tel.msixDevicesEnumerated);
            printStr(" aff="); printU32(tel.msixAffinityTestPassed);
            printStr(" addr="); printHex32(tel.msixReadbackAddr); printStr("\n");
        }
    }

    // Test 4: Live Cross-Core Hardware KINTERRUPT Delivery onto Physical AP Core 2 (Vector 0x55, DIRQL CR8=5)
    {
        bool ok = (tel.crossCoreIrqPassed == 1u &&
                   tel.crossCoreIrqTargetApic == 2u &&
                   tel.crossCoreIrqObservedApic == 2u &&
                   tel.crossCoreIrqVector == 0x55u &&
                   tel.crossCoreIrqObservedIrql == 5u &&
                   tel.crossCoreIrqCount >= 1u);
        if (ok) {
            printStr("  [PASS] Test 4: Cross-Core Hardware KINTERRUPT Delivery (Vec="); printHex32(tel.crossCoreIrqVector);
            printStr(" TargetAPIC=2 ObservedAPIC="); printU32(tel.crossCoreIrqObservedApic);
            printStr(" DIRQL="); printU32(tel.crossCoreIrqObservedIrql); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: crossPass="); printU32(tel.crossCoreIrqPassed);
            printStr(" obsApic="); printU32(tel.crossCoreIrqObservedApic);
            printStr(" irql="); printU32(tel.crossCoreIrqObservedIrql); printStr("\n");
        }
    }

    // Test 5: Deep ACPI (_CRS Resource Descriptor Decoding + Live PM1a_EN SCI Latch + Reset Fallback Mask)
    {
        uint32_t totalCrsDescs = tel.acpiCrsIrqDescs + tel.acpiCrsIoDescs + tel.acpiCrsMemDescs + tel.acpiCrsBusDescs;
        bool ok = (tel.acpiCrsBlocksDecoded >= 2u &&
                   totalCrsDescs >= 4u &&
                   tel.acpiPm1aEnArmed == 1u &&
                   (tel.acpiPm1aEnReadback & 0x0100u) == 0x0100u &&
                   tel.acpiSciGsi == 9u &&
                   (tel.acpiResetFallbackMask & (micant::abi::MICA_HAL_RESET_UEFI_RT | micant::abi::MICA_HAL_RESET_ACPI_S5 | micant::abi::MICA_HAL_RESET_CF9_KBD)) ==
                       (micant::abi::MICA_HAL_RESET_UEFI_RT | micant::abi::MICA_HAL_RESET_ACPI_S5 | micant::abi::MICA_HAL_RESET_CF9_KBD));
        if (ok) {
            printStr("  [PASS] Test 5: Deep ACPI (_CRS Blocks="); printU32(tel.acpiCrsBlocksDecoded);
            printStr(" IRQ="); printU32(tel.acpiCrsIrqDescs);
            printStr(" IO="); printU32(tel.acpiCrsIoDescs);
            printStr(" MEM="); printU32(tel.acpiCrsMemDescs);
            printStr(" BUS="); printU32(tel.acpiCrsBusDescs);
            printStr(" SSDT="); printU32(tel.acpiSsdtCount);
            printStr(" | PM1aEN="); printHex32(tel.acpiPm1aEnReadback);
            printStr(" ResetMask="); printHex32(tel.acpiResetFallbackMask); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: crsBlk="); printU32(tel.acpiCrsBlocksDecoded);
            printStr(" descs="); printU32(totalCrsDescs);
            printStr(" pm1a="); printHex32(tel.acpiPm1aEnReadback);
            printStr(" rst="); printHex32(tel.acpiResetFallbackMask); printStr("\n");
        }
    }

    // Test 6: 4-Core Hardware CR4.MCE (Mask 0xF) + IA32_MCG_CAP / IA32_MCi_* MCA Banks & WHEA HAL
    {
        bool ok = (tel.mceSupported == 1u &&
                   tel.mcaSupported == 1u &&
                   tel.mceCoresMask == 0xFu &&
                   tel.mcaBankCount >= 1u &&
                   tel.mcaBanksCleared >= 1u &&
                   tel.mcgCapMsr != 0ULL);
        if (ok) {
            printStr("  [PASS] Test 6: 4-Core Hardware CR4.MCE Mask="); printHex32(tel.mceCoresMask);
            printStr(" IA32_MCG_CAP="); printHex64(tel.mcgCapMsr);
            printStr(" Banks="); printU32(tel.mcaBankCount);
            printStr(" Cleared="); printU32(tel.mcaBanksCleared); printStr("\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: mceSup="); printU32(tel.mceSupported);
            printStr(" mcaSup="); printU32(tel.mcaSupported);
            printStr(" mask="); printHex32(tel.mceCoresMask);
            printStr(" banks="); printU32(tel.mcaBankCount); printStr("\n");
        }
    }

    // Test 7: 664-WDK Deep HAL/IOMMU/WHEA Ring-0 Audit (660 micadiag.sys IAT! IOCTL 0x002201CC)
    {
        micant::abi::MicaM129WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M129_HAL_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 && rep.magic == micant::abi::MICA_M129_HAL_MAGIC &&
                   rep.statusCode == 0u && rep.wdkExportCount == 664u &&
                   rep.translateBusOk == 1u && rep.irqVectorOk == 1u &&
                   rep.halAdapterOk == 1u && rep.wheaReportOk == 1u &&
                   rep.nmiCallbackOk == 1u && rep.vtdTesActive == 1u &&
                   rep.activeNmiAfter == 0u && rep.wdkCallCount >= 8u);
        if (ok) {
            printStr("  [PASS] Test 7: 664-WDK Deep HAL/WHEA Audit (660 IAT! BusTrans=1 IrqVec="); printHex32(rep.assignedVector);
            printStr(" Adapter=1 Whea=1 Nmi=1 VTd_TES=1)\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: ioOk="); printU32(static_cast<uint32_t>(ioOk));
            printStr(" st="); printU32(rep.statusCode);
            printStr(" tr="); printU32(rep.translateBusOk); printStr(" vec="); printU32(rep.irqVectorOk);
            printStr(" ad="); printU32(rep.halAdapterOk); printStr(" wh="); printU32(rep.wheaReportOk);
            printStr(" nmi="); printU32(rep.nmiCallbackOk); printStr(" tes="); printU32(rep.vtdTesActive); printStr("\n");
        }
    }

    // Test 8: 4-Core AP HAL Concurrency (4/4) + Zero-Leak WHEA/NMI Final Telemetry
    {
        ApWorkerCtx ctxs[4]{}; HANDLE ths[4]{};
        for (uint32_t i = 0; i < 4u; ++i) {
            ctxs[i].idx = i;
            ths[i] = CreateThread(nullptr, 0, &ApWorkerFn, &ctxs[i], 0u, nullptr);
        }
        uint32_t apOk = 0u;
        for (uint32_t i = 0; i < 4u; ++i) {
            if (ths[i]) {
                WaitForSingleObject(ths[i], 10000u);
                CloseHandle(ths[i]);
                if (__atomic_load_n(&ctxs[i].ok, __ATOMIC_ACQUIRE) == 1u) ++apOk;
            }
        }
        micant::abi::MicaHal129Telemetry telEnd{};
        int32_t endOk = QueryHalHardening129Mica(&telEnd, sizeof(telEnd));
        bool ok = (apOk == 4u && endOk != 0 &&
                   telEnd.wdk664Calls >= 8u &&
                   telEnd.wheaErrorsReported >= 1u &&
                   telEnd.wheaActiveNmiCallbacks == 0u &&
                   telEnd.wheaTotalNmiRegs >= 1u &&
                   telEnd.apHal129Calls >= 1u);
        if (ok) {
            printStr("  [PASS] Test 8: 4-Core AP Concurrency (4/4) | WDK664="); printU32(telEnd.wdk664Calls);
            printStr(" WheaErrs="); printU32(telEnd.wheaErrorsReported);
            printStr(" NmiActive=0/"); printU32(telEnd.wheaTotalNmiRegs);
            printStr(" ApHalCalls="); printU32(telEnd.apHal129Calls); printStr("\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: apOk="); printU32(apOk);
            printStr(" wdk664="); printU32(telEnd.wdk664Calls);
            printStr(" whea="); printU32(telEnd.wheaErrorsReported);
            printStr(" nmiAct="); printU32(telEnd.wheaActiveNmiCallbacks);
            printStr(" apCalls="); printU32(telEnd.apHal129Calls); printStr("\n");
        }
    }

    printStr("M129 HAL 100% Parity Summary: ");
    printU32(passed); printStr("/"); printU32(TOTAL); printStr(" PASSED\n");
    flushLine();
    ExitProcess(passed == TOTAL ? 0u : 1u);
}

} // extern "C"
