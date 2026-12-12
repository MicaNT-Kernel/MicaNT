/**
 * @file win32_boot_hal_sec_scale_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Boot + HAL + CPU Security Production-Scale
 *        Hardware Verification Suite (Milestone 52 — Final Path A Max-Out).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Multi-Entry BCD Store (3 profiles) + Cryptographic Measured-Boot SHA-256
 *           PCR0-8 Chain with Ring-0 Independent PCR[8] Verification.
 *   Test 2: Clean-Room ACPI 6.x DSDT AML Bytecode Interpreter (Scope/Device/Method/Name/
 *           EISAID _HID PCIe Root PNP0A08/PNP0A03 + _S5 Sleep State).
 *   Test 3: True 4/4-Core Hardware x2APIC MSR Mode (BSP + AP Cores 1..3 mask == 0xF).
 *   Test 4: Full PCIe MSI-X Table & PBA Hardware Manager (vector mask/unmask readback +
 *           live PBA QWORD0) + Live Intel VT-d DMAR IOMMU MMIO Probe (VER/CAP/ECAP/GSTS).
 *   Test 5: Per-Driver Ring-0 KASLR in PML4[501] (256-slot randomized high-half loader +
 *           live micacrypto.sys reload proving two randomized bases & 0 PFN leak).
 *   Test 6: Control Flow Guard (CFG) Indirect-Call Guard Bitmaps (SetProcessMitigationPolicy,
 *           SetProcessValidCallTargets, CheckCfgCallTargetMica allow valid + block +3/unreg
 *           with STATUS_CONTROL_FLOW_VIOLATION 0xC0000409 / Win32 1282).
 *   Test 7: Intel CET Hardware Probe (CPUID 7.0 CET_SS/CET_IBT + CR4.CET telemetry) &
 *           Live Kernel Patch Protection (KPP / PatchGuard) SHA-256 Watchdog (4 baselines:
 *           ntoskrnl .text, RO-IDT, RO-GDT, SYSCALL MSRs + 1-bit tamper self-test).
 *   Test 8: Ring-0 .sys 74-Export WDK Audit (\Device\MicaDiag IOCTL 0x00220060:
 *           HalQueryIommuInfo, HalQueryMsixInfo, KeVerifyKernelIntegrity, KeCheckCfgTarget).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/boot_hal_sec.hpp"
#include "micant/shared/abi/cpu_sec.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/mm.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t  QuerySystemModulesMica(void* outBuf, uint32_t bufLen) noexcept;
__declspec(dllimport) int32_t  LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t  UnloadDriverMica(const char* driverName) noexcept;
__declspec(dllimport) int32_t  QueryHmbMmTelemetryMica(micant::abi::MicaHmbMmTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t  SetProcessMitigationPolicy(uint32_t mitigationPolicy, const void* lpBuffer, size_t dwLength) noexcept;
__declspec(dllimport) int32_t  GetProcessMitigationPolicy(void* hProcess, uint32_t mitigationPolicy, void* lpBuffer, size_t dwLength) noexcept;

// Milestone 52 Win32 APIs (all 0-syscall via kernel32 -> ntdll)
__declspec(dllimport) int32_t  QueryBootHalCpuScaleTelemetryMica(micant::abi::MicaBootHalCpuScaleTelemetry* outTel, uint32_t runKppSelfTest) noexcept;
__declspec(dllimport) int32_t  SetProcessValidCallTargets(
    void* hProcess,
    void* virtualAddress,
    size_t regionSize,
    uint32_t numberOfOffsets,
    micant::abi::MicaCfgCallTargetEntry* offsetInformation
) noexcept;
__declspec(dllimport) int32_t  CheckCfgCallTargetMica(uint64_t targetVa, uint32_t* outStatus) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

} // extern "C"

namespace {

void*  g_hOut = nullptr;
char   g_lineBuf[512]{};
size_t g_lineLen = 0;

void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0) return;
    uint32_t wr = 0;
    WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
    g_lineLen = 0;
}

bool cstrStartsWith(const char* s, const char* pfx) noexcept {
    if (!s || !pfx) return false;
    while (*pfx) {
        if (*s++ != *pfx++) return false;
    }
    return true;
}

bool cstrContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !*needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (needle[j] == '\0') return true;
    }
    return false;
}

bool cstrEqIgnoreCase(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b + 32) : *b;
        if (ca != cb) return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

void printStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    for (size_t i = 0; s[i]; ++i) {
        if (g_lineLen >= sizeof(g_lineBuf) - 1u) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

void printDec(uint64_t v) noexcept {
    char buf[24];
    size_t idx = 0;
    if (v == 0) {
        buf[idx++] = '0';
    } else {
        while (v > 0 && idx < sizeof(buf)) {
            buf[idx++] = static_cast<char>('0' + (v % 10ULL));
            v /= 10ULL;
        }
    }
    char rev[24];
    for (size_t i = 0; i < idx; ++i) rev[i] = buf[idx - 1 - i];
    rev[idx] = '\0';
    printStr(rev);
}

void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i) {
        buf[2 + i] = kHex[(v >> (60 - i * 4)) & 0xFu];
    }
    buf[18] = '\0';
    printStr(buf);
}

void printHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[11];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 8; ++i) {
        buf[2 + i] = kHex[(v >> (28 - i * 4)) & 0xFu];
    }
    buf[10] = '\0';
    printStr(buf);
}

bool bytesNonZero(const uint8_t* p, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != 0u) return true;
    }
    return false;
}

uint64_t findLoadedDriverBase(const char* name) noexcept {
    static micant::abi::MicaSystemModuleSnapshot snap{};
    if (!QuerySystemModulesMica(&snap, sizeof(snap))) return 0ULL;
    for (uint32_t i = 0; i < snap.moduleCount && i < 16u; ++i) {
        if (cstrEqIgnoreCase(snap.modules[i].name, name)) {
            return snap.modules[i].baseVa;
        }
    }
    return 0ULL;
}

// 16-byte aligned CFG test functions (valid target vs unregistered target)
__attribute__((noinline, aligned(16)))
uint64_t cfgValidTargetFn(uint64_t arg) noexcept {
    return (arg << 16) | arg;
}

__attribute__((noinline, aligned(16)))
uint64_t cfgUnregisteredTargetFn(uint64_t arg) noexcept {
    return arg ^ 0xDEADBEEFULL;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("\r\n========================================================================\r\n");
    printStr("  MicaNT Milestone 52: Boot + HAL + CPU Security Production-Scale Suite\r\n");
    printStr("========================================================================\r\n");

    uint32_t passed = 0u;
    constexpr uint32_t kTotal = 8u;

    micant::abi::MicaBootHalCpuScaleTelemetry tel{};
    int32_t qOk = QueryBootHalCpuScaleTelemetryMica(&tel, 0u);

    // ------------------------------------------------------------------------
    // Test 1: Multi-Entry BCD Store + Measured-Boot SHA-256 PCR0-8 Chain
    // ------------------------------------------------------------------------
    {
        bool pcr0Nz = bytesNonZero(tel.pcr0Prefix, sizeof(tel.pcr0Prefix));
        bool pcr8Nz = bytesNonZero(tel.pcr8Digest, sizeof(tel.pcr8Digest));
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_BOOT_HAL_SEC_52_MAGIC &&
                   tel.bootScaleValid == 1u &&
                   tel.bcdEntryCount == 3u &&
                   tel.bcdSelectedEntry == 0u &&
                   cstrContains(tel.bcdSelectedDesc, "MicaNT") &&
                   tel.pcrValidMask == 0x1B7u &&
                   tel.pcrExtendCount >= 9u &&
                   tel.pcr8ChainVerified == 1u &&
                   pcr0Nz && pcr8Nz);
        printStr("[Test 1] Multi-Entry BCD + Measured-Boot PCR0-8 Chain: ");
        printStr("Entries="); printDec(tel.bcdEntryCount);
        printStr(" Sel="); printDec(tel.bcdSelectedEntry);
        printStr(" '"); printStr(tel.bcdSelectedDesc);
        printStr("' PCRMask="); printHex32(tel.pcrValidMask);
        printStr(" Extends="); printDec(tel.pcrExtendCount);
        printStr(" PCR8Verify="); printDec(tel.pcr8ChainVerified);
        printStr(ok ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 2: Clean-Room ACPI 6.x DSDT AML Bytecode Interpreter
    // ------------------------------------------------------------------------
    {
        bool ok = (qOk != 0 &&
                   tel.amlParsedOk == 1u &&
                   tel.amlNamespaceObjects >= 10u &&
                   tel.amlScopeCount >= 1u &&
                   tel.amlDeviceCount >= 1u &&
                   tel.amlMethodCount >= 1u &&
                   tel.amlNameOpCount >= 1u &&
                   tel.amlPciRootFound == 1u &&
                   cstrStartsWith(tel.amlPciRootHid, "PNP0A0"));
        printStr("[Test 2] Clean-Room ACPI 6.x DSDT AML Interpreter: ");
        printStr("Objs="); printDec(tel.amlNamespaceObjects);
        printStr(" Scopes="); printDec(tel.amlScopeCount);
        printStr(" Devs="); printDec(tel.amlDeviceCount);
        printStr(" Methods="); printDec(tel.amlMethodCount);
        printStr(" Names="); printDec(tel.amlNameOpCount);
        printStr(" PciRoot="); printStr(tel.amlPciRootHid[0] ? tel.amlPciRootHid : "(none)");
        printStr(" S5="); printDec(tel.amlS5SlpTypA);
        printStr(ok ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 3: True 4/4-Core Hardware x2APIC MSR Mode (BSP + AP Cores 1..3)
    // ------------------------------------------------------------------------
    {
        bool ok = (qOk != 0 &&
                   tel.x2ApicSupported == 1u &&
                   tel.x2ApicActive == 1u &&
                   tel.x2ApicCoresMask == 0xFu);
        printStr("[Test 3] Hardware x2APIC MSR Mode (4/4 Physical Cores): ");
        printStr("Sup="); printDec(tel.x2ApicSupported);
        printStr(" Active="); printDec(tel.x2ApicActive);
        printStr(" CoresMask="); printHex32(tel.x2ApicCoresMask);
        printStr(ok ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 4: PCIe MSI-X Table/PBA Hardware Manager + Intel VT-d DMAR MMIO
    // ------------------------------------------------------------------------
    {
        bool msixOk = (tel.msixDeviceCount >= 1u &&
                       tel.msixActiveTableSize >= 2u &&
                       tel.msixMaskRoundtripOk == 1u &&
                       tel.msixPbaReadOk == 1u &&
                       tel.msixFirstVendorDev != 0u);
        bool vtdOk  = (tel.vtdDmarFound == 1u &&
                       tel.vtdDrhdCount >= 1u &&
                       tel.vtdMmioMapped == 1u &&
                       tel.vtdHostAddrWidth >= 39u &&
                       tel.vtdDrhdPhys != 0ULL &&
                       tel.vtdVersionReg != 0u &&
                       tel.vtdCapReg != 0ULL);
        bool ok = (qOk != 0 && msixOk && vtdOk);
        printStr("[Test 4] PCIe MSI-X Table/PBA + Intel VT-d DMAR MMIO: ");
        printStr("MSIXDevs="); printDec(tel.msixDeviceCount);
        printStr(" TblSz="); printDec(tel.msixActiveTableSize);
        printStr(" MaskRT="); printDec(tel.msixMaskRoundtripOk);
        printStr(" PBA="); printHex64(tel.msixPbaQword0);
        printStr(" | VTdDMAR="); printDec(tel.vtdDmarFound);
        printStr(" HAW="); printDec(tel.vtdHostAddrWidth);
        printStr(" VER="); printHex32(tel.vtdVersionReg);
        printStr(" CAP="); printHex64(tel.vtdCapReg);
        printStr(ok ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 5: Per-Driver Ring-0 KASLR + Live micacrypto.sys Reload Proof
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaHmbMmTelemetry mmBefore{}, mmAfter{};
        (void)QueryHmbMmTelemetryMica(&mmBefore);

        // Ensure clean state if micacrypto.sys happened to be loaded
        (void)UnloadDriverMica("micacrypto.sys");
        (void)QueryHmbMmTelemetryMica(&mmBefore);

        uint64_t base1 = 0ULL;
        uint64_t base2 = 0ULL;
        int32_t l1 = LoadDriverMica("\\Windows\\System32\\drivers\\micacrypto.sys", "micacrypto.sys");
        if (l1) base1 = findLoadedDriverBase("micacrypto.sys");
        int32_t u1 = UnloadDriverMica("micacrypto.sys");

        int32_t l2 = LoadDriverMica("\\Windows\\System32\\drivers\\micacrypto.sys", "micacrypto.sys");
        if (l2) base2 = findLoadedDriverBase("micacrypto.sys");
        int32_t u2 = UnloadDriverMica("micacrypto.sys");

        // Guard against the 1/255 chance of drawing the identical random slot twice
        if (base1 != 0ULL && base2 == base1) {
            int32_t l3 = LoadDriverMica("\\Windows\\System32\\drivers\\micacrypto.sys", "micacrypto.sys");
            if (l3) base2 = findLoadedDriverBase("micacrypto.sys");
            (void)UnloadDriverMica("micacrypto.sys");
        }
        (void)QueryHmbMmTelemetryMica(&mmAfter);

        bool pfnClean = (mmAfter.pfnFreePages == mmBefore.pfnFreePages);
        bool ok = (tel.driverKaslrActive == 1u &&
                   tel.driverKaslrSlotsAllocated >= 3u &&
                   tel.driverKaslrBase0 > 0xFFFFFA8000000000ULL &&
                   tel.driverKaslrBase1 > 0xFFFFFA8000000000ULL &&
                   tel.driverKaslrBase0 != tel.driverKaslrBase1 &&
                   l1 != 0 && u1 != 0 && l2 != 0 && u2 != 0 &&
                   base1 > 0xFFFFFA8000000000ULL &&
                   base2 > 0xFFFFFA8000000000ULL &&
                   base1 != base2 &&
                   pfnClean);
        printStr("[Test 5] Per-Driver Ring-0 KASLR (PML4[501]): ");
        printStr("Boot0="); printHex64(tel.driverKaslrBase0);
        printStr(" Boot1="); printHex64(tel.driverKaslrBase1);
        printStr(" Reload1="); printHex64(base1);
        printStr(" Reload2="); printHex64(base2);
        printStr(" FreePFN="); printDec(mmBefore.pfnFreePages);
        printStr("->"); printDec(mmAfter.pfnFreePages);
        printStr(ok ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 6: Control Flow Guard (CFG) Indirect-Call Guard Bitmaps
    // ------------------------------------------------------------------------
    {
        uint32_t cfgPolicy = 1u;
        int32_t setPolOk = SetProcessMitigationPolicy(
            micant::abi::MICA_MITIGATION_POLICY_CFG, &cfgPolicy, sizeof(cfgPolicy)
        );
        uint32_t queriedPol = 0u;
        int32_t getPolOk = GetProcessMitigationPolicy(
            GetCurrentProcess(), micant::abi::MICA_MITIGATION_POLICY_CFG, &queriedPol, sizeof(queriedPol)
        );

        uint64_t validVa = reinterpret_cast<uint64_t>(&cfgValidTargetFn);
        uint64_t unregVa = reinterpret_cast<uint64_t>(&cfgUnregisteredTargetFn);
        uint64_t regBase = (validVa < unregVa ? validVa : unregVa) & ~0xFFFULL;
        uint64_t regSize = 16384ULL;

        micant::abi::MicaCfgCallTargetEntry entry{};
        entry.offset = validVa - regBase;
        entry.flags  = 1ULL; // CFG_CALL_TARGET_VALID

        int32_t setTgtOk = SetProcessValidCallTargets(
            GetCurrentProcess(), reinterpret_cast<void*>(regBase), static_cast<size_t>(regSize), 1u, &entry
        );

        uint32_t stValid = 0xFFFFFFFFu;
        int32_t chkValid = CheckCfgCallTargetMica(validVa, &stValid);
        uint64_t callRes = 0ULL;
        if (chkValid) {
            using CfgFn = uint64_t (*)(uint64_t) noexcept;
            volatile CfgFn indFn = reinterpret_cast<CfgFn>(validVa);
            callRes = indFn(0x52ULL);
        }

        uint32_t stMid = 0u;
        int32_t chkMid = CheckCfgCallTargetMica(validVa + 3ULL, &stMid);
        uint32_t errMid = GetLastError();

        uint32_t stUnreg = 0u;
        int32_t chkUnreg = CheckCfgCallTargetMica(unregVa, &stUnreg);
        uint32_t errUnreg = GetLastError();

        micant::abi::MicaBootHalCpuScaleTelemetry telCfg{};
        (void)QueryBootHalCpuScaleTelemetryMica(&telCfg, 0u);

        bool ok = (setPolOk != 0 && getPolOk != 0 && queriedPol == 1u &&
                   setTgtOk != 0 &&
                   chkValid != 0 && stValid == 0u && callRes == 0x00520052ULL &&
                   chkMid == 0 && stMid == micant::abi::MICA_STATUS_CONTROL_FLOW_VIOLATION &&
                   errMid == micant::abi::MICA_ERROR_CONTROL_FLOW_VIOLATION &&
                   chkUnreg == 0 && stUnreg == micant::abi::MICA_STATUS_CONTROL_FLOW_VIOLATION &&
                   errUnreg == micant::abi::MICA_ERROR_CONTROL_FLOW_VIOLATION &&
                   telCfg.cfgProcessEnabled == 1u &&
                   telCfg.cfgValidTargetsCount == 1u &&
                   telCfg.cfgChecksPassed >= 1ULL &&
                   telCfg.cfgViolationsBlocked >= 2ULL);
        printStr("[Test 6] Control Flow Guard (CFG) Bitmaps: ");
        printStr("En="); printDec(telCfg.cfgProcessEnabled);
        printStr(" Tgts="); printDec(telCfg.cfgValidTargetsCount);
        printStr(" Pass="); printDec(telCfg.cfgChecksPassed);
        printStr(" Blk="); printDec(telCfg.cfgViolationsBlocked);
        printStr(" MidSt="); printHex32(stMid);
        printStr(" Err="); printDec(errMid);
        printStr(ok ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 7: Intel CET Hardware Probe + Live KPP Cryptographic Integrity Watchdog
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaBootHalCpuScaleTelemetry telKpp{};
        int32_t kppQ = QueryBootHalCpuScaleTelemetryMica(&telKpp, 1u); // Trigger live sweep + 1-bit tamper self-test!
        bool cetClean = (telKpp.cetSsSupported <= 1u &&
                         telKpp.cetIbtSupported <= 1u &&
                         telKpp.cetCr4Enabled <= 1u &&
                         telKpp.cetShadowStackReady <= 1u);
        bool kppOk = (kppQ != 0 &&
                      telKpp.kppInitialized == 1u &&
                      telKpp.kppBaselineCount == 4u &&
                      telKpp.kppSweepCount >= 2u &&
                      telKpp.kppAllBaselinesIntact == 1u &&
                      telKpp.kppLastSweepOk == 1u &&
                      telKpp.kppTamperDetections >= 1u &&
                      telKpp.kppTextHashPrefix != 0ULL &&
                      telKpp.kppIdtHashPrefix != 0ULL &&
                      telKpp.kppGdtHashPrefix != 0ULL &&
                      telKpp.kppMsrHashPrefix != 0ULL);
        bool ok = cetClean && kppOk;
        printStr("[Test 7] Intel CET Probe + Live KPP SHA-256 Watchdog: ");
        printStr("CET(SS="); printDec(telKpp.cetSsSupported);
        printStr(",IBT="); printDec(telKpp.cetIbtSupported);
        printStr(",CR4="); printDec(telKpp.cetCr4Enabled);
        printStr(") | KPP Base="); printDec(telKpp.kppBaselineCount);
        printStr(" Sweeps="); printDec(telKpp.kppSweepCount);
        printStr(" Intact="); printDec(telKpp.kppAllBaselinesIntact);
        printStr(" TamperDet="); printDec(telKpp.kppTamperDetections);
        printStr(" Text="); printHex64(telKpp.kppTextHashPrefix);
        printStr(ok ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 8: Ring-0 .sys 74-Export WDK Audit (\Device\MicaDiag IOCTL 0x00220060)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaBootHalSecScaleAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* devName = "\\Device\\MicaDiag";
        for (size_t i = 0; devName[i] && i + 1 < sizeof(req.deviceName); ++i) {
            req.deviceName[i] = devName[i];
        }
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_BOOT_HAL_SEC_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_BOOT_HAL_SEC_52_MAGIC &&
                   rep.exportsTested == 4u &&
                   rep.iommuQueryOk == 1u &&
                   rep.iommuDmarFound == 1u &&
                   rep.iommuVersionReg != 0u &&
                   rep.iommuCapReg != 0ULL &&
                   rep.msixQueryOk == 1u &&
                   rep.msixDeviceCount >= 1u &&
                   rep.msixTableSize >= 2u &&
                   rep.msixMaskRoundtripOk == 1u &&
                   rep.kppVerifyOk == 1u &&
                   rep.kppSweepCount >= 3u &&
                   rep.cfgValidAllowedOk == 1u &&
                   rep.cfgInvalidBlockedOk == 1u &&
                   rep.driverKaslrHighHalfOk == 1u &&
                   rep.driverSelfBaseVa > 0xFFFFFA8000000000ULL);
        printStr("[Test 8] Ring-0 .sys 74-Export WDK Audit (MicaDiag 0x220060): ");
        printStr("Exp="); printDec(rep.exportsTested);
        printStr(" IOMMU="); printDec(rep.iommuDmarFound);
        printStr(" MSIX="); printDec(rep.msixDeviceCount);
        printStr(" KPP="); printDec(rep.kppVerifyOk);
        printStr("("); printDec(rep.kppSweepCount);
        printStr(") CFG="); printDec(rep.cfgValidAllowedOk);
        printStr("/"); printDec(rep.cfgInvalidBlockedOk);
        printStr(" SelfBase="); printHex64(rep.driverSelfBaseVa);
        printStr(ok ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (ok) passed++;
    }

    printStr("========================================================================\r\n");
    printStr("  M52 BOOT+HAL+CPU-SEC SCALE RESULT: ");
    printDec(passed);
    printStr("/");
    printDec(kTotal);
    printStr(passed == kTotal ? " ALL PASSED!\r\n" : " FAILED!\r\n");
    printStr("========================================================================\r\n");

    ExitProcess(passed == kTotal ? 0u : 1u);
}
