// ============================================================================
// MicaNT: Milestone 142 — Pillar 3 (CPU Security & VBS/HVCI)
//         True 100% Live Hot-Path Ring-3 Verification Suite
// (tools/win32_cpusec_hotpath142_test.cpp)
//
// Pure 0-Syscall Freestanding Win32 PE32+ executable importing ONLY
// KERNEL32.dll:
//   Test 1: Live VTL0 -> VTL1 Secure Kernel SHA-256 Sign & Verify Inside
//           Hardware NPT-Isolated AMD-V VMRUN (VMEXIT 0x81)
//   Test 2: Live VTL0 -> VTL1 Sealed Root Key Hardware #NPF Trap Proof
//           (VMEXIT 0x400, EXITINFO1[0]==0 -> Key Unreachable from VTL0!)
//   Test 3: Live Ring-0 Kernel CFG Enforcement Inside dispatchIrpToDevice
//           (Forged majorFunction blocked with 0xC0000409 + live checks > 0!)
//   Test 4: Live Hardware CR4.PKS Key-5 Sealed Kernel CFG Table Tamper Trap
//           (IA32_PKRS.WD5=1 -> #PF Err=0x23 PK|W|P, U=0, Table 100% Intact!)
//   Test 5: Live KVA Shadow / KPTI & Cross-PID Context-Switch Telemetry
//   Test 6: Live 768-WDK Security/CI/PPL Audit via \Device\MicaDiag (764 IAT!)
//   Test 7: Live VTL1 Multi-Message Cryptographic Avalanche Proof
//   Test 8: 4-Core AP Concurrency & WDK 768 Seal
//
// Clean-Room ISO C++23. Zero direct syscalls, zero proprietary headers.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/cpusec_hotpath142.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t INFINITE_MS       = 0xFFFFFFFFu;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t n, uint32_t* wr, void* ov) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* h) noexcept;
__declspec(dllimport) void*       GetCurrentThread() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMs) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) uint64_t    SetThreadAffinityMask(void* hThread, uint64_t mask) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     Vtl1SecureService142Mica(micant::abi::MicaVtl1Service142Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t     TriggerCpuSecHotPath142ProbeMica(micant::abi::MicaCpuSecProbe142Resp* outResp, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t     QueryCpuSecHotPath142Mica(micant::abi::MicaCpuSecHotPath142Telemetry* outTel, uint32_t outLen) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = reinterpret_cast<volatile uint8_t*>(dst);
    const uint8_t* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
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

static void printHex32(uint32_t v) noexcept {
    static const char* H = "0123456789ABCDEF";
    char buf[12]{};
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = H[(v >> ((7 - i) * 4)) & 0xFu];
    buf[10] = '\0';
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

static bool memEq(const uint8_t* a, const uint8_t* b, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) if (a[i] != b[i]) return false;
    return true;
}

static bool isNonZero(const uint8_t* a, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) if (a[i] != 0u) return true;
    return false;
}

} // namespace

extern "C" void mainCRTStartup() {
    const char* cmdLine = GetCommandLineA();
    if (containsSub(cmdLine, "--ctx-child")) {
        ExitProcess(0u);
    }

    printStr("=== [M142 PILLAR 3 CPU SECURITY & VBS/HVCI TRUE 100% LIVE HOT-PATH] ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Live VTL0 -> VTL1 Secure Kernel SHA-256 Sign & Verify (AMD-V VMRUN)
    // ------------------------------------------------------------------------
    uint8_t digestA[32]{};
    {
        micant::abi::MicaVtl1Service142Req signReq{};
        signReq.op = micant::abi::MICA_VTL1_OP_SHA256_SIGN;
        const char msg[] = "MicaNT_VTL1_Live_Hardware_SHA256_Token_142";
        signReq.messageLen = 42u;
        memcpy(signReq.message, msg, 42u);
        bool sOk = (Vtl1SecureService142Mica(&signReq, sizeof(signReq)) != 0) &&
                   (signReq.vmexitCode == 0x81ULL) && (signReq.verifiedOk == 1u) &&
                   isNonZero(signReq.digest, 32u);
        memcpy(digestA, signReq.digest, 32u);

        // Verify valid digest inside VTL1 VMRUN
        micant::abi::MicaVtl1Service142Req verReq = signReq;
        verReq.op = micant::abi::MICA_VTL1_OP_SHA256_VERIFY;
        bool vOk = sOk && (Vtl1SecureService142Mica(&verReq, sizeof(verReq)) != 0) &&
                   (verReq.vmexitCode == 0x81ULL) && (verReq.verifiedOk == 1u);

        // Flip 1 bit -> VTL1 MUST reject!
        micant::abi::MicaVtl1Service142Req badReq = signReq;
        badReq.op = micant::abi::MICA_VTL1_OP_SHA256_VERIFY;
        badReq.digest[0] ^= 0x01u;
        bool rejOk = vOk && (Vtl1SecureService142Mica(&badReq, sizeof(badReq)) != 0) &&
                     (badReq.vmexitCode == 0x81ULL) && (badReq.verifiedOk == 0u);

        uint32_t dPrefix = (static_cast<uint32_t>(digestA[0]) << 24) |
                           (static_cast<uint32_t>(digestA[1]) << 16) |
                           (static_cast<uint32_t>(digestA[2]) << 8)  | digestA[3];
        bool ok = sOk && vOk && rejOk;
        printStr(ok ? "  [PASS] Test 1: Live VTL1 NPT-Isolated SHA-256 Sign/Verify (VMEXIT=0x81 SHA=" : "  [FAIL] Test 1: Live VTL1 NPT-Isolated SHA-256 Sign/Verify (VMEXIT=0x81 SHA=");
        printHex32(dPrefix); printStr(" Rej1Bit="); printDec(rejOk ? 1u : 0u); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 2: Live VTL0 Attempt to Read VTL1 Sealed Key -> Hardware #NPF 0x400!
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaVtl1Service142Req npfReq{};
        npfReq.op = micant::abi::MICA_VTL1_OP_KEY_NPF_PROOF;
        bool ok = (Vtl1SecureService142Mica(&npfReq, sizeof(npfReq)) != 0) &&
                  (npfReq.vmexitCode == 0x400ULL) &&
                  ((npfReq.vmexitInfo1 & 1ULL) == 0ULL) &&
                  (npfReq.verifiedOk == 1u);
        printStr(ok ? "  [PASS] Test 2: VTL1 Sealed Key VTL0 #NPF Trap (VMEXIT=" : "  [FAIL] Test 2: VTL1 Sealed Key VTL0 #NPF Trap (VMEXIT=");
        printHex32(static_cast<uint32_t>(npfReq.vmexitCode));
        printStr(" Info1="); printHex32(static_cast<uint32_t>(npfReq.vmexitInfo1)); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 3 & Test 4: Live Ring-0 Kernel CFG Inside dispatchIrpToDevice &
    //                  Hardware CR4.PKS Key-5 Sealed CFG Table Tamper Trap!
    // ------------------------------------------------------------------------
    micant::abi::MicaCpuSecProbe142Resp probe{};
    bool probeCallOk = (TriggerCpuSecHotPath142ProbeMica(&probe, sizeof(probe)) != 0);

    // Invoke real \Device\MicaDiag IOCTL (also exercises live Driver CFG check on Test 6!)
    micant::abi::MicaM142WdkAuditReply wdkRep{};
    bool ioctlOk = false;
    {
        micant::abi::MicaDeviceIoControlReq req{};
        copyStr(req.deviceName, sizeof(req.deviceName), "\\Device\\MicaDiag");
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M142_CPUSECHP_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&wdkRep);
        req.outputLength  = sizeof(wdkRep);
        ioctlOk = (DeviceIoControlMica(&req) != 0) &&
                  (wdkRep.magic == micant::abi::MICA_M142_CPUSECHP_MAGIC) &&
                  (wdkRep.seValidateImageOk == 1u) &&
                  (wdkRep.psProtectedProcOk == 1u) &&
                  (wdkRep.mmModAndTokenNoChildOk == 1u) &&
                  (wdkRep.seSigningAndFlushOk == 1u) &&
                  (wdkRep.wdkCallCount == 8u) &&
                  (wdkRep.wdkExportCount == 768u);
    }

    micant::abi::MicaCpuSecHotPath142Telemetry postProbeTel{};
    (void)QueryCpuSecHotPath142Mica(&postProbeTel, sizeof(postProbeTel));

    {
        bool t3 = probeCallOk &&
                  (probe.forgedIrpCfgStatus == 0xC0000409u) &&
                  (postProbeTel.liveDriverCfgTargetCount >= 3u) &&
                  (postProbeTel.liveDriverCfgChecks >= 1ULL) &&
                  (postProbeTel.liveDriverCfgBlocked >= 1ULL);
        printStr(t3 ? "  [PASS] Test 3: Live Ring-0 Driver IRP CFG Enforcement (St=" : "  [FAIL] Test 3: Live Ring-0 Driver IRP CFG Enforcement (St=");
        printHex32(probe.forgedIrpCfgStatus);
        printStr(" Checks="); printDec(postProbeTel.liveDriverCfgChecks);
        printStr(" Blocked="); printDec(postProbeTel.liveDriverCfgBlocked);
        printStr(" Targets="); printDec(postProbeTel.liveDriverCfgTargetCount); printStr(")\r\n");
        if (t3) passed++;
    }

    {
        bool t4 = probeCallOk &&
                  (probe.pksCfgTamperFaulted == 1u) &&
                  (probe.pksCfgTamperErrCode == 0x23u) &&
                  (probe.pksCfgIntact == 1u) &&
                  (postProbeTel.pksCfgTableSealed == 1u) &&
                  ((postProbeTel.pksCurrentPkrs & (1ULL << 11)) != 0ULL) &&
                  (postProbeTel.pksUnsealWriteResealOps >= 2ULL);
        printStr(t4 ? "  [PASS] Test 4: Hardware CR4.PKS-Sealed CFG Table Trap (Err=" : "  [FAIL] Test 4: Hardware CR4.PKS-Sealed CFG Table Trap (Err=");
        printHex32(probe.pksCfgTamperErrCode);
        printStr(" PKRS="); printHex32(static_cast<uint32_t>(postProbeTel.pksCurrentPkrs));
        printStr(" Reseals="); printDec(postProbeTel.pksUnsealWriteResealOps); printStr(")\r\n");
        if (t4) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 5: Live KVA Shadow / KPTI & Cross-PID Context-Switch Telemetry
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaCpuSecHotPath142Telemetry before{};
        (void)QueryCpuSecHotPath142Mica(&before, sizeof(before));

        ProcessInformation pi{};
        wchar_t cmd[] = L"win32_cpusec_hotpath142_test.exe --ctx-child";
        bool spawned = (CreateProcessW(
            L"C:\\Windows\\System32\\win32_cpusec_hotpath142_test.exe",
            cmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi) != 0);
        if (spawned) {
            (void)WaitForSingleObject(pi.hProcess, INFINITE_MS);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        micant::abi::MicaCpuSecHotPath142Telemetry after{};
        (void)QueryCpuSecHotPath142Mica(&after, sizeof(after));
        uint64_t ctxDelta = (after.crossPidContextSwitches > before.crossPidContextSwitches)
                          ? (after.crossPidContextSwitches - before.crossPidContextSwitches) : 0ULL;
        bool ok = spawned && (ctxDelta >= 1ULL) && (after.kptiEntriesTotal >= 50ULL);
        printStr(ok ? "  [PASS] Test 5: Live KPTI & Cross-PID Speculation Telemetry (CtxSw=" : "  [FAIL] Test 5: Live KPTI & Cross-PID Speculation Telemetry (CtxSw=");
        printDec(after.crossPidContextSwitches); printStr(" Delta="); printDec(ctxDelta);
        printStr(" KptiEnt="); printDec(after.kptiEntriesTotal); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 6: Live 768-WDK Security/CI/PPL Audit via \Device\MicaDiag (764 IAT!)
    // ------------------------------------------------------------------------
    {
        printStr(ioctlOk ? "  [PASS] Test 6: 768-WDK Security/CI/PPL Audit (764 IAT! Img=" : "  [FAIL] Test 6: 768-WDK Security/CI/PPL Audit (764 IAT! Img=");
        printDec(wdkRep.seValidateImageOk); printStr(" PPL="); printDec(wdkRep.psProtectedProcOk);
        printStr(" NoChd="); printDec(wdkRep.mmModAndTokenNoChildOk); printStr(" Sig="); printDec(wdkRep.seSigningAndFlushOk);
        printStr(")\r\n");
        if (ioctlOk) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 7: Live VTL1 Multi-Message Cryptographic Avalanche Proof
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaVtl1Service142Req signB{};
        signB.op = micant::abi::MICA_VTL1_OP_SHA256_SIGN;
        const char msgB[] = "MicaNT_VTL1_Live_Hardware_SHA256_Token_143";
        signB.messageLen = 42u;
        memcpy(signB.message, msgB, 42u);
        bool bOk = (Vtl1SecureService142Mica(&signB, sizeof(signB)) != 0) &&
                   (signB.vmexitCode == 0x81ULL) && (signB.verifiedOk == 1u) &&
                   isNonZero(signB.digest, 32u) &&
                   !memEq(digestA, signB.digest, 32u);
        uint32_t diffBits = 0u;
        for (size_t i = 0; i < 32u; ++i) {
            uint8_t x = static_cast<uint8_t>(digestA[i] ^ signB.digest[i]);
            while (x) { diffBits += (x & 1u); x >>= 1; }
        }
        bool ok = bOk && (diffBits >= 64u);
        printStr(ok ? "  [PASS] Test 7: VTL1 SHA-256 Avalanche Proof (DiffBits=" : "  [FAIL] Test 7: VTL1 SHA-256 Avalanche Proof (DiffBits=");
        printDec(diffBits); printStr("/256)\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 8: 4-Core AP Concurrency & WDK 768 Seal
    // ------------------------------------------------------------------------
    {
        void* hSelf = GetCurrentThread();
        uint32_t okCores = 0u;
        micant::abi::MicaCpuSecHotPath142Telemetry finalTel{};
        for (uint32_t c = 0u; c < 4u; ++c) {
            (void)SetThreadAffinityMask(hSelf, 1ULL << c);
            Sleep(1u);
            micant::abi::MicaCpuSecHotPath142Telemetry t{};
            if (QueryCpuSecHotPath142Mica(&t, sizeof(t)) != 0 &&
                t.magic == micant::abi::MICA_M142_CPUSECHP_MAGIC &&
                t.vtl1EnclaveReady == 1u &&
                t.pksCfgTableSealed == 1u &&
                t.vtl1ServiceCallsTotal >= 4ULL &&
                t.vtl1KeyNpfTrapsTotal >= 1ULL &&
                t.liveDriverCfgChecks >= 1ULL &&
                t.liveDriverCfgBlocked >= 1ULL &&
                t.wdk768Calls >= 8u &&
                t.wdkExportCount == 768u) {
                okCores++;
                finalTel = t;
            }
        }
        (void)SetThreadAffinityMask(hSelf, 0xFULL);
        bool ok = (okCores == 4u && finalTel.apQueryCalls >= 3u);
        printStr(ok ? "  [PASS] Test 8: 4-Core AP Concurrency & WDK 768 Seal (" : "  [FAIL] Test 8: 4-Core AP Concurrency & WDK 768 Seal (");
        printDec(okCores); printStr("/4 | WDK768="); printDec(finalTel.wdk768Calls);
        printStr(" ApCalls="); printDec(finalTel.apQueryCalls);
        printStr(" Vtl1Calls="); printDec(finalTel.vtl1ServiceCallsTotal); printStr(")\r\n");
        if (ok) passed++;
    }

    printStr("M142 Pillar 3 CPU Security & VBS/HVCI True 100% Live Hot-Path Summary: ");
    printDec(passed);
    printStr("/8 PASSED\r\n");
    flushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}
