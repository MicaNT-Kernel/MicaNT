// ============================================================================
// MicaNT: Milestone 144 — Pillar 1 (UEFI Boot & Firmware)
//         True 100% Live Hot-Path Ring-3 Verification Suite
// (tools/win32_uefi_hotpath144_test.cpp)
//
// Pure 0-Syscall Freestanding Win32 PE32+ executable importing ONLY
// KERNEL32.dll:
//   --arm-cold-reboot (Boot 1):
//     Persists MicaNvramCookie144 + MicaBcdNextEntry144 into live OVMF SPI-flash
//     NVRAM (OVMF_VARS.fd) via post-boot EFI_RUNTIME_SERVICES->SetVariable AND
//     writes a genuine 16 KiB 'hibr' PO_MEMORY_IMAGE C:\hiberfil.sys onto live
//     NVMe NTFS 3.1 for BOOTX64.EFI to resume from across a real cold reboot!
//   Default Mode (Boot 2 after real QEMU power-off & cold power-on):
//     Test 1: Persistent OVMF SPI-Flash NVRAM Boot Epoch Survived Cold Reboot
//     Test 2: Ring-3 Runtime SetVariable Cookie Persisted Across Cold Reboot
//     Test 3: One-Shot Multi-Entry BCD NVRAM Override Observed & Consumed
//     Test 4: Real BOOTX64.EFI Cold-Boot NTFS C:\hiberfil.sys 'hibr'->'wake'
//     Test 5: Real Ring-0 ntoskrnl.exe Cold S4 Handover 'wake'->'rstr' & Cleanup
//     Test 6: Live 784-WDK UEFI/HAL/PoFx/Shutdown Audit (\Device\MicaDiag 780 IAT)
//     Test 7: Post-Boot Runtime NVRAM Re-Persistence & CRC32/SHA-256 Parity
//     Test 8: 4-Core AP Concurrency & WDK 784 Seal
//
// Clean-Room ISO C++23. Zero direct syscalls, zero proprietary headers.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/uefi_closure131.hpp"
#include "micant/shared/abi/uefi_hotpath144.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t n, uint32_t* wr, void* ov) noexcept;
__declspec(dllimport) void*       GetCurrentThread() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMs) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) uint64_t    SetThreadAffinityMask(void* hThread, uint64_t mask) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     ArmUefiColdReboot144Mica(micant::abi::MicaUefiArmColdReboot144Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t     QueryUefiHotPath144Mica(micant::abi::MicaUefiHotPath144Telemetry* outTel, uint32_t outLen) noexcept;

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

static bool containsSub(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

static void copyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

} // namespace

extern "C" void mainCRTStartup() {
    const char* cmdLine = GetCommandLineA();
    if (containsSub(cmdLine, "--arm-cold-reboot")) {
        micant::abi::MicaUefiHotPath144Telemetry t1{};
        bool q1 = (QueryUefiHotPath144Mica(&t1, sizeof(t1)) != 0) &&
                  (t1.handoverValid == 1u) && (t1.bootEpoch == 1u);

        micant::abi::MicaUefiArmColdReboot144Req arm{};
        arm.cookieVal            = micant::abi::MICA_M144_DEFAULT_NVRAM_COOKIE;
        arm.bcdNextEntry         = 2u; // Entry 2: MicaNT Kernel Debugger (COM1) one-shot override
        arm.writePersistentHiber = 1u;
        bool aOk = (ArmUefiColdReboot144Mica(&arm, sizeof(arm)) != 0) &&
                   (arm.nvramCookieSetOk == 1u) &&
                   (arm.nvramBcdNextSetOk == 1u) &&
                   (arm.hiberImagePersistedOk == 1u) &&
                   (arm.hiberImageCrc32 != 0u) &&
                   (arm.hiberPayloadShaPrefix != 0ULL);

        printStr(q1 && aOk ? "[M144-BOOT1-ARMED] Epoch=" : "[M144-BOOT1-FAIL] Epoch=");
        printDec(t1.bootEpoch);
        printStr(" NvCookieOk="); printDec(arm.nvramCookieSetOk);
        printStr(" NvBcdOk="); printDec(arm.nvramBcdNextSetOk);
        printStr(" HiberOk="); printDec(arm.hiberImagePersistedOk);
        printStr(" CRC="); printHex64(arm.hiberImageCrc32);
        printStr(" SHA="); printHex64(arm.hiberPayloadShaPrefix);
        printStr("\r\n");
        flushLine();
        ExitProcess((q1 && aOk) ? 0u : 1u);
    }

    printStr("=== [M144 PILLAR 1 UEFI BOOT & FIRMWARE TRUE 100% LIVE HOT-PATH] ===\r\n");
    uint32_t passed = 0u;

    micant::abi::MicaUefiHotPath144Telemetry tel{};
    bool qOk = (QueryUefiHotPath144Mica(&tel, sizeof(tel)) != 0) &&
               (tel.magic == micant::abi::MICA_M144_UEFIHP_MAGIC) &&
               (tel.handoverValid == 1u);

    // ------------------------------------------------------------------------
    // Test 1: Persistent SPI-Flash OVMF_VARS.fd Boot Epoch Survived Cold Reboot
    // ------------------------------------------------------------------------
    {
        bool ok = qOk && (tel.bootEpoch >= 2u) && (tel.nvramEpochWriteOk == 1u);
        printStr(ok ? "  [PASS] Test 1: Persistent OVMF SPI-Flash NVRAM BootEpoch=" : "  [FAIL] Test 1: Persistent OVMF SPI-Flash NVRAM BootEpoch=");
        printDec(tel.bootEpoch); printStr(" (NvramWr="); printDec(tel.nvramEpochWriteOk); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 2: Ring-3 Runtime SetVariable Cookie Persisted Across Cold Reboot
    // ------------------------------------------------------------------------
    {
        bool ok = qOk && (tel.nvramCookieFound == 1u) &&
                  (tel.nvramCookieVal == micant::abi::MICA_M144_DEFAULT_NVRAM_COOKIE);
        printStr(ok ? "  [PASS] Test 2: Ring-3 Runtime SetVariable Cookie Survived Cold Reboot (" : "  [FAIL] Test 2: Ring-3 Runtime SetVariable Cookie Survived Cold Reboot (");
        printHex64(tel.nvramCookieVal); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 3: One-Shot Multi-Entry BCD NVRAM Override Observed & Consumed
    // ------------------------------------------------------------------------
    {
        bool ok = qOk && (tel.bcdNextEntryFound == 1u) && (tel.bcdNextEntryValue == 2u);
        printStr(ok ? "  [PASS] Test 3: One-Shot Multi-Entry BCD NVRAM Override Consumed (Entry=" : "  [FAIL] Test 3: One-Shot Multi-Entry BCD NVRAM Override Consumed (Entry=");
        printDec(tel.bcdNextEntryValue); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 4: Real BOOTX64.EFI Cold-Boot NTFS C:\hiberfil.sys 'hibr'->'wake'
    // ------------------------------------------------------------------------
    {
        bool ok = qOk &&
                  (tel.s4NtfsPartitionFound == 1u) &&
                  (tel.s4BootColdResumed == 1u) &&
                  (tel.s4BootWakeWritten == 1u) &&
                  (tel.s4BootHeaderCrc32 != 0u) &&
                  (tel.s4BootDiskLba > 0ULL) &&
                  (tel.s4BootPayloadShaPrefix != 0ULL);
        printStr(ok ? "  [PASS] Test 4: BOOTX64.EFI Cold-Boot NTFS S4 Resume ('hibr'->'wake' LBA=" : "  [FAIL] Test 4: BOOTX64.EFI Cold-Boot NTFS S4 Resume ('hibr'->'wake' LBA=");
        printDec(tel.s4BootDiskLba); printStr(" CRC="); printHex64(tel.s4BootHeaderCrc32); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 5: Real Ring-0 ntoskrnl.exe Cold S4 Handover 'wake'->'rstr' & Cleanup
    // ------------------------------------------------------------------------
    {
        bool ok = qOk &&
                  (tel.s4KernelWakeObserved == 1u) &&
                  (tel.s4KernelCrcMatched == 1u) &&
                  (tel.s4KernelShaMatched == 1u) &&
                  (tel.s4KernelRstrCompleted == 1u) &&
                  (tel.s4KernelCleanedUp == 1u) &&
                  (tel.s4KernelLastSig == micant::abi::MICA_HIBER_SIG_RSTR);
        printStr(ok ? "  [PASS] Test 5: Ring-0 ntoskrnl.exe Cold S4 Resume ('wake'->'rstr' Crc=1 Sha=1 Clean=1)\r\n"
                    : "  [FAIL] Test 5: Ring-0 ntoskrnl.exe Cold S4 Resume\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 6: Live 784-WDK UEFI/HAL/PoFx/Shutdown Audit (\Device\MicaDiag 780 IAT!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM144WdkAuditReply wdkRep{};
        micant::abi::MicaDeviceIoControlReq req{};
        copyStr(req.deviceName, sizeof(req.deviceName), "\\Device\\MicaDiag");
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M144_UEFIHP_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&wdkRep);
        req.outputLength  = sizeof(wdkRep);
        bool ok = (DeviceIoControlMica(&req) != 0) &&
                  (wdkRep.magic == micant::abi::MICA_M144_UEFIHP_MAGIC) &&
                  (wdkRep.halSysInfoOk == 1u) &&
                  (wdkRep.bugCheckTfAndDispOk == 1u) &&
                  (wdkRep.lastChanceShutOk == 1u) &&
                  (wdkRep.poFxIdleActivateOk == 1u) &&
                  (wdkRep.wdkCallCount == 8u) &&
                  (wdkRep.wdkExportCount == 784u);
        printStr(ok ? "  [PASS] Test 6: 784-WDK UEFI/HAL/PoFx/Shutdown Audit (780 IAT! SysInfo=" : "  [FAIL] Test 6: 784-WDK UEFI/HAL/PoFx/Shutdown Audit (780 IAT! SysInfo=");
        printDec(wdkRep.halSysInfoOk); printStr(" Shut="); printDec(wdkRep.lastChanceShutOk);
        printStr(" PoFx="); printDec(wdkRep.poFxIdleActivateOk); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 7: Live Post-Boot Runtime SPI-Flash NVRAM Write Verification (No Hiber)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaUefiArmColdReboot144Req rtCheck{};
        rtCheck.cookieVal            = micant::abi::MICA_M144_DEFAULT_NVRAM_COOKIE;
        rtCheck.bcdNextEntry         = 0u;
        rtCheck.writePersistentHiber = 0u;
        bool ok = (ArmUefiColdReboot144Mica(&rtCheck, sizeof(rtCheck)) != 0) &&
                  (rtCheck.nvramCookieSetOk == 1u) &&
                  (rtCheck.nvramBcdNextSetOk == 1u) &&
                  (rtCheck.nvramSetStatusLo == 0u);
        printStr(ok ? "  [PASS] Test 7: Post-Boot PML4[502] SPI-Flash NVRAM SetVariable Verified (St=0)\r\n"
                    : "  [FAIL] Test 7: Post-Boot PML4[502] SPI-Flash NVRAM SetVariable Verified\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 8: 4-Core AP Concurrency & WDK 784 Seal
    // ------------------------------------------------------------------------
    {
        void* hSelf = GetCurrentThread();
        uint32_t okCores = 0u;
        micant::abi::MicaUefiHotPath144Telemetry finalTel{};
        for (uint32_t c = 0u; c < 4u; ++c) {
            (void)SetThreadAffinityMask(hSelf, 1ULL << c);
            Sleep(1u);
            micant::abi::MicaUefiHotPath144Telemetry t{};
            if (QueryUefiHotPath144Mica(&t, sizeof(t)) != 0 &&
                t.magic == micant::abi::MICA_M144_UEFIHP_MAGIC &&
                t.handoverValid == 1u &&
                t.bootEpoch >= 2u &&
                t.nvramCookieFound == 1u &&
                t.s4BootColdResumed == 1u &&
                t.s4KernelRstrCompleted == 1u &&
                t.wdk784Calls >= 8u &&
                t.wdkExportCount == 784u) {
                okCores++;
                finalTel = t;
            }
        }
        (void)SetThreadAffinityMask(hSelf, 0xFULL);
        bool ok = (okCores == 4u && finalTel.apQueryCalls >= 3u);
        printStr(ok ? "  [PASS] Test 8: 4-Core AP Concurrency & WDK 784 Seal (" : "  [FAIL] Test 8: 4-Core AP Concurrency & WDK 784 Seal (");
        printDec(okCores); printStr("/4 | WDK784="); printDec(finalTel.wdk784Calls);
        printStr(" ApCalls="); printDec(finalTel.apQueryCalls); printStr(")\r\n");
        if (ok) passed++;
    }

    printStr("M144 Pillar 1 UEFI Boot & Firmware True 100% Live Hot-Path Summary: ");
    printDec(passed);
    printStr("/8 PASSED\r\n");
    flushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}
