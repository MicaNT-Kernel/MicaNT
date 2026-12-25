// ============================================================================
// MicaNT: Milestone 128 — Deep UEFI Boot, Runtime Services, MAT W^X,
//         4-Core IA32_PAT Write-Combining & Win32 Firmware Tables Suite
// (tools/win32_uefi100_test.cpp)
//
// Zero direct syscalls (dynamic IAT via kernel32.dll ONLY).
// -Wall -Wextra -Werror clean, freestanding ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/uefi_hardening128.hpp"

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

// Authentic Win32 Firmware Tables & UEFI Variable APIs (kernel32.dll -> ntdll.dll IAT)
__declspec(dllimport) uint32_t EnumSystemFirmwareTables(uint32_t providerSig, void* buf, uint32_t bufSize) noexcept;
__declspec(dllimport) uint32_t GetSystemFirmwareTable(uint32_t providerSig, uint32_t tableId, void* buf, uint32_t bufSize) noexcept;
__declspec(dllimport) uint32_t GetFirmwareEnvironmentVariableW(const wchar_t* lpName, const wchar_t* lpGuid, void* pBuf, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  SetFirmwareEnvironmentVariableW(const wchar_t* lpName, const wchar_t* lpGuid, void* pVal, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  QueryUefiHardening128Mica(micant::abi::MicaUefi128Telemetry* outTel, uint32_t outLen) noexcept;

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

static uint8_t g_apAcpiBuf[4][1024]{};

uint32_t ApWorkerFn(void* param) noexcept {
    auto* c = static_cast<ApWorkerCtx*>(param);
    uint32_t ids[32]{};
    uint32_t enumBytes = EnumSystemFirmwareTables(micant::abi::MICA_FW_TABLE_SIG_ACPI, ids, sizeof(ids));
    uint32_t facpSig   = 0x50434146u; // 'FACP'
    uint32_t tblBytes  = GetSystemFirmwareTable(
        micant::abi::MICA_FW_TABLE_SIG_ACPI, facpSig, g_apAcpiBuf[c->idx & 3u], sizeof(g_apAcpiBuf[0])
    );
    micant::abi::MicaUefi128Telemetry tel{};
    int32_t qOk = QueryUefiHardening128Mica(&tel, sizeof(tel));
    bool ok = (enumBytes >= 16u && tblBytes >= 116u && qOk != 0 &&
               tel.magic == micant::abi::MICA_M128_UEFI_MAGIC &&
               tel.patActualMsr == micant::abi::MICA_EXPECTED_IA32_PAT_MSR);
    __atomic_store_n(&c->ok, ok ? 1u : 0u, __ATOMIC_RELEASE);
    return ok ? 0u : 1u;
}

static uint8_t g_smbiosBuf[8300]{};
static uint8_t g_acpiTableBuf[16384]{};

} // namespace

void mainCRTStartup() noexcept {
    g_out = GetStdHandle(0xFFFFFFF5u); // STD_OUTPUT_HANDLE
    printStr("=== MicaNT Milestone 128: Deep UEFI Boot, Runtime Services & IA32_PAT 100% Parity ===\n");

    uint32_t passed = 0u;
    constexpr uint32_t TOTAL = 8u;

    micant::abi::MicaUefi128Telemetry tel{};
    int32_t telOk = QueryUefiHardening128Mica(&tel, sizeof(tel));

    // Test 1: Live Post-Boot UEFI Runtime Services via PML4[502] (GetTime/GetVariable/GetNextVariableName/QueryVariableInfo)
    {
        bool ok = (telOk != 0 && tel.magic == micant::abi::MICA_M128_UEFI_MAGIC &&
                   tel.handoverValid == 1u &&
                   tel.rtServicesVa >= 0xFFFFFB0000000000ULL &&
                   tel.rtGetTimeOk == 1u && tel.rtYear >= 2020u &&
                   tel.rtGetVarOk == 1u && tel.rtEnumVarsOk == 1u &&
                   tel.rtEnumeratedVarCount >= 1u &&
                   tel.rtQueryVarInfoOk == 1u && tel.rtMaxVarStorage > 0ULL &&
                   tel.rtResetWired == 1u);
        if (ok) {
            printStr("  [PASS] Test 1: Post-Boot UEFI RT PML4[502] Vendor='");
            printStr(tel.firmwareVendor);
            printStr("' Date="); printU32(tel.rtYear); printStr("-"); printU32(tel.rtMonth); printStr("-"); printU32(tel.rtDay);
            printStr(" Vars="); printU32(tel.rtEnumeratedVarCount);
            printStr(" MaxStore="); printU32(static_cast<uint32_t>(tel.rtMaxVarStorage)); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: Post-Boot UEFI RT valid="); printU32(tel.handoverValid);
            printStr(" time="); printU32(tel.rtGetTimeOk); printStr(" getv="); printU32(tel.rtGetVarOk);
            printStr(" enum="); printU32(tel.rtEnumeratedVarCount); printStr(" qinfo="); printU32(tel.rtQueryVarInfoOk);
            printStr("\n");
        }
    }

    // Test 2: Live Post-Boot Win32 SetFirmwareEnvironmentVariableW -> GetFirmwareEnvironmentVariableW -> Delete Round-Trip
    {
        static const wchar_t kMicaGuidW[] = L"{4D494341-3132-3830-5545-464952543132}";
        static const wchar_t kVarNameW[]  = L"MicaWin32Uefi128";
        uint8_t tx[16] = { 'M','I','C','A','N','T','_','U','E','F','I','_','1','2','8','!' };
        uint8_t rx[16]{};

        int32_t  setOk = SetFirmwareEnvironmentVariableW(kVarNameW, kMicaGuidW, tx, sizeof(tx));
        uint32_t got   = GetFirmwareEnvironmentVariableW(kVarNameW, kMicaGuidW, rx, sizeof(rx));
        int32_t  delOk = SetFirmwareEnvironmentVariableW(kVarNameW, kMicaGuidW, nullptr, 0u);
        uint32_t after = GetFirmwareEnvironmentVariableW(kVarNameW, kMicaGuidW, rx, sizeof(rx));

        bool match = (got == sizeof(tx));
        for (size_t i = 0; match && i < sizeof(tx); ++i) {
            if (rx[i] != tx[i]) match = false;
        }
        bool ok = (tel.rtSetVarRoundtripOk == 1u && setOk != 0 && match && delOk != 0 && after == 0u);
        if (ok) {
            printStr("  [PASS] Test 2: Win32 Set/GetFirmwareEnvironmentVariableW Live Post-Boot Round-Trip (16B + Clean Delete)\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: bootRt="); printU32(tel.rtSetVarRoundtripOk);
            printStr(" set="); printU32(static_cast<uint32_t>(setOk));
            printStr(" got="); printU32(got); printStr(" del="); printU32(static_cast<uint32_t>(delOk));
            printStr(" after="); printU32(after); printStr("\n");
        }
    }

    // Test 3: PML4[502] EFI_MEMORY_ATTRIBUTES_TABLE W^X Enforcement + SecureBoot DB Audit
    {
        bool ok = (tel.matWxEnforced == 1u && tel.matDescriptorCount >= 1u &&
                   (tel.matRoPages > 0u || tel.matXpPages > 0u) &&
                   tel.matStaticPtsUsed >= 1u);
        if (ok) {
            printStr("  [PASS] Test 3: PML4[502] MAT W^X Active (MAT="); printU32(tel.matTableFound);
            printStr(" Descs="); printU32(tel.matDescriptorCount);
            printStr(" RO="); printU32(tel.matRoPages);
            printStr(" XP="); printU32(tel.matXpPages);
            printStr(" StaticPTs="); printU32(tel.matStaticPtsUsed);
            printStr(" | SB="); printU32(tel.secureBoot);
            printStr(" BootOrder="); printU32(tel.bootOrderCount);
            printStr(" PK="); printU32(tel.pkSize); printStr("B)\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: MAT W^X enforced="); printU32(tel.matWxEnforced);
            printStr(" descs="); printU32(tel.matDescriptorCount);
            printStr(" ro="); printU32(tel.matRoPages); printStr(" xp="); printU32(tel.matXpPages); printStr("\n");
        }
    }

    // Test 4: 4-Core Hardware IA32_PAT (MSR 0x277 == 0x0007050100070406) + GOP PAT4 WC + MmMapIoSpaceEx WC
    {
        bool gopHasPat = ((tel.gopPteSample & (1ULL << 12)) != 0ULL || (tel.gopPteSample & (1ULL << 7)) != 0ULL);
        bool gopNoUc   = ((tel.gopPteSample & ((1ULL << 3) | (1ULL << 4))) == 0ULL);
        bool mmExPat   = ((tel.mmioExWcPteSample & (1ULL << 7)) != 0ULL) &&
                         ((tel.mmioExWcPteSample & ((1ULL << 3) | (1ULL << 4))) == 0ULL);
        bool ok = (tel.patSupported == 1u &&
                   tel.patCoresMask == 0xFu &&
                   tel.patActualMsr == micant::abi::MICA_EXPECTED_IA32_PAT_MSR &&
                   tel.gopWcActive == 1u && tel.gopWcPages >= 512u && gopHasPat && gopNoUc &&
                   tel.mmioExWcTested == 1u && mmExPat);
        if (ok) {
            printStr("  [PASS] Test 4: 4-Core IA32_PAT MSR="); printHex64(tel.patActualMsr);
            printStr(" Mask="); printHex32(tel.patCoresMask);
            printStr(" GOP_WC="); printU32(tel.gopWcPages);
            printStr("pg PTE="); printHex64(tel.gopPteSample);
            printStr(" MmExWC_PTE="); printHex64(tel.mmioExWcPteSample); printStr("\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: patSup="); printU32(tel.patSupported);
            printStr(" mask="); printHex32(tel.patCoresMask);
            printStr(" msr="); printHex64(tel.patActualMsr);
            printStr(" gopWc="); printU32(tel.gopWcActive);
            printStr(" gopPte="); printHex64(tel.gopPteSample);
            printStr(" mmEx="); printU32(tel.mmioExWcTested); printStr("\n");
        }
    }

    // Test 5: Win32 EnumSystemFirmwareTables + GetSystemFirmwareTable('RSMB' & 'ACPI') Raw Binary + Checksum Verification
    {
        uint32_t rsmbIds[4]{};
        uint32_t rsmbEnum = EnumSystemFirmwareTables(micant::abi::MICA_FW_TABLE_SIG_RSMB, rsmbIds, sizeof(rsmbIds));
        uint32_t rsmbLen  = GetSystemFirmwareTable(micant::abi::MICA_FW_TABLE_SIG_RSMB, 0u, g_smbiosBuf, sizeof(g_smbiosBuf));
        uint32_t rsmbDeclaredLen = 0u;
        if (rsmbLen >= 8u) {
            rsmbDeclaredLen = static_cast<uint32_t>(g_smbiosBuf[4]) |
                              (static_cast<uint32_t>(g_smbiosBuf[5]) << 8) |
                              (static_cast<uint32_t>(g_smbiosBuf[6]) << 16) |
                              (static_cast<uint32_t>(g_smbiosBuf[7]) << 24);
        }
        bool rsmbOk = (rsmbEnum == 4u && rsmbLen >= 32u && rsmbDeclaredLen + 8u == rsmbLen &&
                       tel.smbiosValid == 1u && tel.smbiosStructCount >= 4u);

        uint32_t acpiIds[32]{};
        uint32_t acpiEnum = EnumSystemFirmwareTables(micant::abi::MICA_FW_TABLE_SIG_ACPI, acpiIds, sizeof(acpiIds));
        uint32_t acpiCount = acpiEnum / 4u;
        uint32_t facpLen = GetSystemFirmwareTable(micant::abi::MICA_FW_TABLE_SIG_ACPI, 0x50434146u /*'FACP'*/, g_acpiTableBuf, sizeof(g_acpiTableBuf));
        uint8_t facpSum = 0u;
        for (uint32_t i = 0; i < facpLen; ++i) facpSum = static_cast<uint8_t>(facpSum + g_acpiTableBuf[i]);
        uint32_t apicLen = GetSystemFirmwareTable(micant::abi::MICA_FW_TABLE_SIG_ACPI, 0x43495041u /*'APIC'*/, g_acpiTableBuf, sizeof(g_acpiTableBuf));
        uint8_t apicSum = 0u;
        for (uint32_t i = 0; i < apicLen; ++i) apicSum = static_cast<uint8_t>(apicSum + g_acpiTableBuf[i]);
        bool acpiOk = (acpiCount >= 4u && facpLen >= 116u && facpSum == 0u && apicLen >= 44u && apicSum == 0u);

        if (rsmbOk && acpiOk) {
            printStr("  [PASS] Test 5: Win32 GetSystemFirmwareTable 'RSMB'="); printU32(rsmbLen);
            printStr("B (SMBIOS "); printU32(tel.smbiosMajor); printStr("."); printU32(tel.smbiosMinor);
            printStr(" BIOS='"); printStr(tel.smbiosBiosVendor);
            printStr("' Sys='"); printStr(tel.smbiosSysProduct);
            printStr("' RAM="); printU32(tel.smbiosTotalRamMb);
            printStr("MB) | 'ACPI'="); printU32(acpiCount);
            printStr(" tables (FACP="); printU32(facpLen); printStr("B, APIC="); printU32(apicLen); printStr("B, sum=0)\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: rsmbOk="); printU32(rsmbOk ? 1u : 0u);
            printStr(" rsmbLen="); printU32(rsmbLen);
            printStr(" acpiCnt="); printU32(acpiCount);
            printStr(" facp="); printU32(facpLen); printStr(" sum="); printU32(facpSum); printStr("\n");
        }
    }

    // Test 6: BCD Kernel Policy Enforcement (/KASLR /HIGHHALF /SIGNEDBOOT /KPP /NOEXECUTE=ALWAYSON)
    {
        uint32_t reqFlags = micant::abi::MICA_BCD_POL_KASLR |
                            micant::abi::MICA_BCD_POL_HIGHHALF |
                            micant::abi::MICA_BCD_POL_SIGNEDBOOT |
                            micant::abi::MICA_BCD_POL_KPP |
                            micant::abi::MICA_BCD_POL_NX_ALWAYSON;
        bool ok = ((tel.bcdPolicyFlags & reqFlags) == reqFlags &&
                   tel.bcdKaslr == 1u && tel.bcdSignedBoot == 1u && tel.bcdSafeMode == 0u);
        if (ok) {
            printStr("  [PASS] Test 6: BCD Policy Enforcement Flags="); printHex32(tel.bcdPolicyFlags);
            printStr(" (KASLR=1 HIGHHALF=1 SIGNEDBOOT=1 KPP=1 NX=ALWAYSON SafeMode=0)\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: BCD Flags="); printHex32(tel.bcdPolicyFlags); printStr("\n");
        }
    }

    // Test 7: 656-WDK Deep UEFI/HAL Ring-0 Audit (652 micadiag.sys IAT -> ExFwVar/HalEnvVar/HalRtc/HalReturn/KeFlush/KeInvAll/MmMapIoSpaceEx WC!)
    {
        micant::abi::MicaM128WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M128_UEFI_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 && rep.magic == micant::abi::MICA_M128_UEFI_MAGIC &&
                   rep.statusCode == 0u && rep.wdkExportCount == 656u &&
                   rep.exFwVarOk == 1u && rep.halEnvVarOk == 1u &&
                   rep.halRtcOk == 1u && rep.halReturnWiredOk == 1u &&
                   rep.cacheFlushOk == 1u && rep.mmioExWcOk == 1u &&
                   rep.wdkCallCount >= 8u);
        if (ok) {
            printStr("  [PASS] Test 7: 656-WDK UEFI/HAL Audit (652 IAT! ExFwVar=1 HalEnv=1 HalRtc=");
            printU32(rep.rtcYear); printStr("-"); printU32(rep.rtcMonth); printStr("-"); printU32(rep.rtcDay);
            printStr(" CacheFlush=1 MmExWC_VA="); printHex64(rep.mmioExWcPte); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: ioOk="); printU32(static_cast<uint32_t>(ioOk));
            printStr(" st="); printU32(rep.statusCode);
            printStr(" exFw="); printU32(rep.exFwVarOk); printStr(" halEnv="); printU32(rep.halEnvVarOk);
            printStr(" rtc="); printU32(rep.halRtcOk); printStr(" cache="); printU32(rep.cacheFlushOk);
            printStr(" mmEx="); printU32(rep.mmioExWcOk); printStr("\n");
        }
    }

    // Test 8: 4-Core AP Firmware Table & Telemetry Concurrency + Final Live Counter Audit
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
        micant::abi::MicaUefi128Telemetry telEnd{};
        int32_t endOk = QueryUefiHardening128Mica(&telEnd, sizeof(telEnd));
        bool ok = (apOk == 4u && endOk != 0 &&
                   telEnd.wdk656Calls >= 10u &&
                   telEnd.fwApiCalls >= 12u &&
                   telEnd.apFwCalls >= 1u &&
                   telEnd.acpiFirmwareTableOps >= 4u);
        if (ok) {
            printStr("  [PASS] Test 8: 4-Core AP Concurrency (4/4) | WDK656="); printU32(telEnd.wdk656Calls);
            printStr(" FwApiCalls="); printU32(telEnd.fwApiCalls);
            printStr(" ApFwCalls="); printU32(telEnd.apFwCalls);
            printStr(" AcpiOps="); printU32(telEnd.acpiFirmwareTableOps); printStr("\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: apOk="); printU32(apOk);
            printStr(" wdk656="); printU32(telEnd.wdk656Calls);
            printStr(" fwApi="); printU32(telEnd.fwApiCalls);
            printStr(" apFw="); printU32(telEnd.apFwCalls); printStr("\n");
        }
    }

    printStr("M128 UEFI 100% Parity Summary: ");
    printU32(passed); printStr("/"); printU32(TOTAL); printStr(" PASSED\n");
    ExitProcess(passed == TOTAL ? 0u : 1u);
}

} // extern "C"
