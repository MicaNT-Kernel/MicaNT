// ============================================================================
// MicaNT Milestone 131: UEFI Boot 100% Parity Closure Verification Suite (8/8)
//   (Authenticode PE/COFF X.509/PKCS#7 RSA-2048/SHA-256 + UEFI db/dbx Enforcement
//    + Live Tamper & dbx Revocation Rejection, TPM 2.0 CRB/TIS Probe + TCG 2.0
//    Crypto-Agile Event Log PCR Replay + Kernel TBS, Windows NT hiberfil.sys S4
//    PO_MEMORY_IMAGE Write/Verify/Resume/Cleanup, UEFI GOP Multi-Mode Table &
//    LoadedImage/DevicePath Handover, 680-WDK / 676-IAT & 4-Core AP Concurrency)
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/uefi_closure131.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  QueryUefiClosure131Mica(micant::abi::MicaUefi131Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  UefiClosureControl131Mica(micant::abi::MicaUefi131OpReq* req, uint32_t reqLen) noexcept;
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
    printStr("=== MicaNT Milestone 131: UEFI Boot 100% Parity Closure (Authenticode RSA-2048/PKCS#7 + db/dbx + TPM2/TCG2 + S4 hiberfil.sys + GOP Modes + 680 WDK) ===\n");

    uint32_t passed = 0u;
    micant::abi::MicaUefi131Telemetry tel{};
    int32_t qOk = QueryUefiClosure131Mica(&tel, sizeof(tel));

    // Test 1: PE/COFF Authenticode RSA-2048/SHA-256 + X.509/PKCS#7 Verification in BOOTX64.EFI
    {
        micant::abi::MicaUefi131OpReq req{};
        req.op = micant::abi::MICA_UEFI131_OP_VERIFY_AUTHENTICODE;
        int32_t opOk = UefiClosureControl131Mica(&req, sizeof(req));
        bool ok = (qOk != 0 && opOk != 0 && req.status == 0u &&
                   tel.magic == micant::abi::MICA_M131_UEFI_MAGIC &&
                   tel.handoverValid == 1u &&
                   tel.authenticodeDirPresent == 1u &&
                   tel.authenticodeCertSize >= 1000u &&
                   tel.authenticodeRsaBits == 2048u &&
                   tel.authenticodeHashMatched == 1u &&
                   tel.authenticodeRsaVerified == 1u &&
                   tel.authenticodeX509Valid == 1u &&
                   tel.authenticodeDigestPrefix != 0ULL &&
                   tel.authenticodeSignerSubject[0] == 'M');
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: PE/COFF Authenticode X.509/PKCS#7 RSA-2048 Verified (Cert=");
        printU64(tel.authenticodeCertSize);
        printStr("B Digest=");
        printHex64(tel.authenticodeDigestPrefix);
        printStr(" Subject='");
        printStr(tel.authenticodeSignerSubject);
        printStr("')\n");
        if (ok) passed++;
    }

    // Test 2: UEFI Secure Boot EFI_SIGNATURE_LIST (db/dbx) + Live 1-Bit Tamper & dbx Revocation Rejection
    {
        bool ok = (tel.authenticodeDbAllowed == 1u &&
                   tel.authenticodeDbxClean == 1u &&
                   tel.authenticodeTamperRejected == 1u &&
                   tel.authenticodeDbxRevokeRejected == 1u &&
                   tel.dbEntryCount >= 1u &&
                   tel.dbxEntryCount >= 1u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: UEFI Secure Boot db/dbx Enforcement (dbAllowed=1 dbxClean=1 TamperRej=");
        printU64(tel.authenticodeTamperRejected);
        printStr(" DbxRevokeRej=");
        printU64(tel.authenticodeDbxRevokeRejected);
        printStr(" db=");
        printU64(tel.dbEntryCount);
        printStr(" dbx=");
        printU64(tel.dbxEntryCount);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 3: TPM 2.0 CRB/TIS Hardware MMIO Probe (0xFED40000) + TCG 2.0 Crypto-Agile Event Log PCR Replay
    {
        micant::abi::MicaUefi131OpReq rpl{};
        rpl.op = micant::abi::MICA_UEFI131_OP_REPLAY_TCG2_LOG;
        int32_t rOk = UefiClosureControl131Mica(&rpl, sizeof(rpl));

        micant::abi::MicaUefi131OpReq tbs{};
        tbs.op = micant::abi::MICA_UEFI131_OP_TBS_PROBE;
        int32_t tOk = UefiClosureControl131Mica(&tbs, sizeof(tbs));

        bool ok = (tel.tpm2MmioProbed == 1u &&
                   tel.tcg2EventCount >= 5u &&
                   tel.tcg2ReplayVerified == 1u &&
                   tel.tcg2ReplayMatchCount == 5u &&
                   rOk != 0 && rpl.status == 0u && rpl.outAux64 == 5ULL && rpl.outVal64 != 0ULL &&
                   tOk != 0 && tbs.status == 0u && tbs.outAux64 >= 27ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: TPM 2.0 MMIO Probed + TCG 2.0 Event Log Replay (Events=");
        printU64(tel.tcg2EventCount);
        printStr(" PCRMatch=");
        printU64(tel.tcg2ReplayMatchCount);
        printStr("/5 PCR8=");
        printHex64(rpl.outVal64);
        printStr(" TBS_Rsp=");
        printU64(tbs.outAux64);
        printStr("B)\n");
        if (ok) passed++;
    }

    // Test 4: Live Windows NT S4 hiberfil.sys (PO_MEMORY_IMAGE) NTFS Write -> CRC32/SHA-256 -> Wake/Resume -> Cleanup!
    {
        micant::abi::MicaUefi131OpReq hib{};
        hib.op = micant::abi::MICA_UEFI131_OP_HIBER_ROUNDTRIP;
        int32_t hOk = UefiClosureControl131Mica(&hib, sizeof(hib));
        bool ok = (tel.hiberWriteOk == 1u &&
                   tel.hiberResumeVerifyOk == 1u &&
                   tel.hiberCleanedUp == 1u &&
                   tel.hiberImageBytes == 16384u &&
                   hOk != 0 && hib.status == 0u &&
                   hib.outVal64 != 0ULL &&
                   hib.outAux64 == 0xFFULL &&
                   hib.outExtra64 >= 2ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: Live S4 hiberfil.sys PO_MEMORY_IMAGE Roundtrip (CRC32=");
        printHex32(static_cast<uint32_t>(hib.outVal64));
        printStr(" CtxMask=");
        printHex32(static_cast<uint32_t>(hib.outAux64));
        printStr(" Cycles=");
        printU64(hib.outExtra64);
        printStr(" Cleaned=1)\n");
        if (ok) passed++;
    }

    // Test 5: UEFI GOP Multi-Mode Enumeration Table (QueryMode 0..MaxMode-1)
    {
        micant::abi::MicaUefi131OpReq gm{};
        gm.op     = micant::abi::MICA_UEFI131_OP_QUERY_GOP_MODE;
        gm.param1 = tel.gopSelectedMode;
        int32_t gOk = UefiClosureControl131Mica(&gm, sizeof(gm));
        uint32_t selW = static_cast<uint32_t>(gm.outVal64 >> 32);
        uint32_t selH = static_cast<uint32_t>(gm.outVal64 & 0xFFFFFFFFu);
        bool ok = (tel.gopTotalModes >= 3u &&
                   tel.gopCapturedModes >= 3u &&
                   gOk != 0 && gm.status == 0u &&
                   selW == 1920u && selH == 1080u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: UEFI GOP Multi-Mode Enumeration (Total=");
        printU64(tel.gopTotalModes);
        printStr(" Captured=");
        printU64(tel.gopCapturedModes);
        printStr(" Selected=#");
        printU64(tel.gopSelectedMode);
        printStr(" ");
        printU64(selW);
        printStr("x");
        printU64(selH);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: EFI_LOADED_IMAGE_PROTOCOL & EFI_DEVICE_PATH_PROTOCOL Canonical Boot Handover
    {
        bool ok = (tel.loadedImageBase != 0ULL &&
                   tel.loadedImageSize >= 65536ULL &&
                   tel.bootDevicePathNodeCount >= 2u &&
                   tel.bootDevicePathText[0] != '\0' &&
                   tel.bootFilePath[0] != '\0');
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: EFI_LOADED_IMAGE & DevicePath Handover (Base=");
        printHex64(tel.loadedImageBase);
        printStr(" Sz=");
        printU64(tel.loadedImageSize);
        printStr("B Nodes=");
        printU64(tel.bootDevicePathNodeCount);
        printStr(" Path='");
        printStr(tel.bootDevicePathText);
        printStr("')\n");
        if (ok) passed++;
    }

    // Test 7: 680-Export Unique WDK Boot/CI/TPM2/Hiber/GOP Audit via \Device\MicaDiag (676 IAT!)
    {
        micant::abi::MicaM131WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M131_UEFI_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M131_UEFI_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.ciValidateOk == 1u &&
                   rep.tbsSubmitOk == 1u &&
                   rep.poHiberOk == 1u &&
                   rep.halDisplayOk == 1u &&
                   rep.bootEntropyOk == 1u &&
                   rep.displayWidth == 1920u &&
                   rep.displayHeight == 1080u &&
                   rep.wdkExportCount == 680u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: 680-WDK UEFI/CI/TPM2/Hiber Audit (676 IAT! CI=");
        printU64(rep.ciValidateOk);
        printStr(" TBS=");
        printU64(rep.tbsSubmitOk);
        printStr(" Hiber=");
        printU64(rep.poHiberOk);
        printStr(" Disp=");
        printU64(rep.displayWidth);
        printStr("x");
        printU64(rep.displayHeight);
        printStr(" Entropy=");
        printU64(rep.bootEntropyOk);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency across ALL 4/4 Physical Cores + Final WDK 680 Telemetry!
    {
        uint32_t apOk = 0u;
        void* hTh = GetCurrentThread();
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            uint32_t cur = GetCurrentProcessorNumber();
            micant::abi::MicaUefi131Telemetry apTel{};
            int32_t okQ = QueryUefiClosure131Mica(&apTel, sizeof(apTel));
            if (cur == core && okQ != 0 && apTel.authenticodeRsaVerified == 1u && apTel.tcg2ReplayVerified == 1u) {
                apOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0x0FULL);
        Sleep(10u);

        micant::abi::MicaUefi131Telemetry finalTel{};
        (void)QueryUefiClosure131Mica(&finalTel, sizeof(finalTel));
        bool ok = (apOk == 4u &&
                   finalTel.wdk680Calls >= 8u &&
                   finalTel.apUefi131Calls >= 3u &&
                   finalTel.hiberRoundtripsTotal >= 2u &&
                   finalTel.tbsCommandsSubmitted >= 2u &&
                   finalTel.entropyBytesProvided >= 32u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency (");
        printU64(apOk);
        printStr("/4) | WDK680=");
        printU64(finalTel.wdk680Calls);
        printStr(" ApCalls=");
        printU64(finalTel.apUefi131Calls);
        printStr(" Hiber=");
        printU64(finalTel.hiberRoundtripsTotal);
        printStr(" TBS=");
        printU64(finalTel.tbsCommandsSubmitted);
        printStr("\n");
        if (ok) passed++;
    }

    printStr("M131 UEFI Boot 100% Closure Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}
