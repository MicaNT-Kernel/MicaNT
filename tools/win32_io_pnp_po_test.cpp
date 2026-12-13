/**
 * @file win32_io_pnp_po_test.cpp
 * @brief Authentic 0-Syscall Native Win32 I/O Manager (Io), Plug & Play (PnP),
 *        Power Manager (Po) & Filesystem Filter Manager (FltMgr) Hardware Suite (Milestone 53).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Hardware PnP DevNode Tree Enumeration (HTREE\ROOT\0 -> ACPI_HAL\PNP0C08\0 ->
 *           live Q35 PCIe ECAM Bus 0 devices with canonical PCI\VEN_xxxx&DEV_xxxx IDs).
 *   Test 2: 3-Layer WDM Device Stack (UpperFilter -> FDO -> PDO), Bottom-Up Completion
 *           Unwinding, STATUS_MORE_PROCESSING_REQUIRED Pause+Resume & IoSkipCurrentIrpStackLocation.
 *   Test 3: Plug & Play IRP Lifecycle (START_DEVICE, QUERY_ID, QUERY_DEVICE_RELATIONS,
 *           QUERY_REMOVE_DEVICE, REMOVE_DEVICE) across 3-layer stack & telemetry accounting.
 *   Test 4: Power Manager (Po): ACPI S-States (S0/S5), PoCallDriver/PoSetPowerState
 *           (D0 -> D3 -> D0), & SetThreadExecutionState refcounting + automatic child-exit cleanup.
 *   Test 5: Live Hardware PCIe PMCSR (CapID 0x01) D0 -> D3hot -> D0 transition on Intel
 *           e1000e (8086:10D3) + boot NVMe storage controller unsafe-D3 safety guard.
 *   Test 6: Dynamic Load of Real Ring-0 fltmgr.sys into randomized PML4[501] KASLR slot +
 *           Dual Altitude-Sorted Minifilter Sandwich (385000 High + 320000 Low) on C:\ NTFS 3.1.
 *   Test 7: Active Ring-0 Minifilter Security Blocking (STATUS_ACCESS_DENIED / Win32 Error 5 on
 *           C:\MicaNT\M53BlockedSecret.txt) + Dual-FS Interception on E:\hello_ext4.txt (Ext4).
 *   Test 8: Clean fltmgr.sys Disarm + UnloadDriverMica + Full Zero-Leak & PFN Invariant Audit
 *           (88 WDK exports, 0 active filters, 0 attached stack filters, 0 leaked IRPs/Power refs).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/io.hpp"
#include "micant/shared/abi/mm.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ_VAL  = 0x80000000u;
static constexpr uint32_t OPEN_EXISTING_VAL = 3u;
static constexpr uint32_t INFINITE_MS       = 0xFFFFFFFFu;
static constexpr uint32_t WAIT_OBJECT_0_VAL = 0x00000000u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) void*       CreateFileW(
    const wchar_t* lpFileName,
    uint32_t dwDesiredAccess,
    uint32_t dwShareMode,
    void* lpSecurityAttributes,
    uint32_t dwCreationDisposition,
    uint32_t dwFlagsAndAttributes,
    void* hTemplateFile
) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* app,
    wchar_t* cmd,
    void* pa,
    void* ta,
    int32_t inh,
    uint32_t flags,
    void* env,
    const wchar_t* cwd,
    void* si,
    ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;
__declspec(dllimport) int32_t     QueryHmbMmTelemetryMica(micant::abi::MicaHmbMmTelemetry* outTel) noexcept;

// Milestone 53 Win32 APIs (all 0-syscall via KERNEL32.dll -> NTDLL.dll)
__declspec(dllimport) uint32_t    SetThreadExecutionState(uint32_t esFlags) noexcept;
__declspec(dllimport) int32_t     QueryIoPnpPoTelemetryMica(
    micant::abi::MicaIoPnpPoScaleTelemetry* outTel,
    micant::abi::MicaPnpTreeSnapshot* outTree
) noexcept;
__declspec(dllimport) int32_t     RequestDevicePowerStateMica(
    uint32_t devNodeId,
    uint32_t targetDState,
    uint32_t* outActualDState
) noexcept;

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
    char out[24];
    for (size_t i = 0; i < idx; ++i) out[i] = buf[idx - 1u - i];
    out[idx] = '\0';
    printStr(out);
}

void printHex(uint64_t v, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char out[17];
    if (digits > 16u) digits = 16u;
    for (uint32_t i = 0; i < digits; ++i) {
        uint32_t sh = (digits - 1u - i) * 4u;
        out[i] = kHex[(v >> sh) & 0xFu];
    }
    out[digits] = '\0';
    printStr(out);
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

bool cstrEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a++ != *b++) return false;
    }
    return *a == '\0' && *b == '\0';
}

void copyAscii(char* dst, const char* src, size_t cap) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i]) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

int32_t sendFltMgrAction(uint32_t action, micant::abi::MicaFltMgrAuditReply& outRep) noexcept {
    micant::abi::MicaFltMgrAuditReq req{};
    req.action = action;
    memset(&outRep, 0, sizeof(outRep));

    micant::abi::MicaDeviceIoControlReq ioctl{};
    copyAscii(ioctl.deviceName, "\\Device\\FltMgr", sizeof(ioctl.deviceName));
    ioctl.ioControlCode = micant::abi::MICA_IOCTL_FLTMGR_AUDIT;
    ioctl.inputLength   = sizeof(req);
    ioctl.inputPtr      = reinterpret_cast<uint64_t>(&req);
    ioctl.outputLength  = sizeof(outRep);
    ioctl.outputPtr     = reinterpret_cast<uint64_t>(&outRep);
    return DeviceIoControlMica(&ioctl);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);

    // Child-mode entry for Test 4: acquire SetThreadExecutionState and exit without releasing!
    const char* cmdLine = GetCommandLineA();
    if (cmdLine && cstrContains(cmdLine, "--po-child")) {
        uint32_t prev = SetThreadExecutionState(
            micant::abi::MICA_ES_CONTINUOUS |
            micant::abi::MICA_ES_SYSTEM_REQUIRED |
            micant::abi::MICA_ES_DISPLAY_REQUIRED
        );
        micant::abi::MicaIoPnpPoScaleTelemetry ctel{};
        bool ok = (prev != 0u && QueryIoPnpPoTelemetryMica(&ctel, nullptr) != 0 &&
                   ctel.poSystemRequiredRefs >= 1u && ctel.poDisplayRequiredRefs >= 1u);
        ExitProcess(ok ? 0u : 1u);
    }

    printStr("======================================================================\r\n");
    printStr("  MicaNT Milestone 53: 100% Clean-Room NT x64 Io, PnP, Po & FltMgr    \r\n");
    printStr("  (0-Syscall Native Win32 PE32+ | KERNEL32.dll -> NTDLL.dll IAT)      \r\n");
    printStr("======================================================================\r\n");

    uint32_t passed = 0u;
    const uint32_t total = 8u;

    // ------------------------------------------------------------------------
    // Test 1: Hardware PnP DevNode Tree Enumeration (Root -> ACPI -> Live PCIe)
    // ------------------------------------------------------------------------
    micant::abi::MicaIoPnpPoScaleTelemetry tel0{};
    micant::abi::MicaPnpTreeSnapshot tree{};
    uint32_t e1000NodeId = 0u;
    uint32_t nvmeNodeId  = 0u;
    bool foundAhci = false;
    bool foundRoot = false;
    bool foundAcpi = false;

    if (QueryIoPnpPoTelemetryMica(&tel0, &tree) != 0 &&
        tel0.magic == micant::abi::MICA_IO_PNP_PO_53_MAGIC) {
        for (uint32_t i = 0; i < tree.totalDevNodes && i < micant::abi::MICA_PNP_MAX_DEVNODES; ++i) {
            const auto& n = tree.nodes[i];
            if (cstrEq(n.instanceId, "HTREE\\ROOT\\0") && cstrEq(n.driverName, "ntoskrnl.exe")) foundRoot = true;
            if (cstrEq(n.instanceId, "ACPI_HAL\\PNP0C08\\0") && cstrEq(n.driverName, "acpi.sys")) foundAcpi = true;
            if (n.isPci && n.vendorId == 0x8086u && n.deviceId == 0x10D3u && n.pmCapSupported != 0u) e1000NodeId = n.devNodeId;
            if (n.isPci && n.vendorId == 0x1B36u && n.deviceId == 0x0010u) nvmeNodeId = n.devNodeId;
            if (n.isPci && n.vendorId == 0x8086u && n.deviceId == 0x2922u) foundAhci = true;
        }
    }

    if (tel0.magic == micant::abi::MICA_IO_PNP_PO_53_MAGIC &&
        tree.totalDevNodes >= 9u && tree.pciDevNodes >= 7u &&
        tree.startedDevNodes == tree.totalDevNodes &&
        foundRoot && foundAcpi && e1000NodeId != 0u && nvmeNodeId != 0u && foundAhci) {
        printStr("[Test 1] PASS: Hardware PnP DevNode Tree (Nodes=");
        printDec(tree.totalDevNodes);
        printStr(" PCI=");
        printDec(tree.pciDevNodes);
        printStr(" PMCap=");
        printDec(tree.pmCapableDevices);
        printStr(" | Root+ACPI+NVMe+e1000e(Id=");
        printDec(e1000NodeId);
        printStr(")+AHCI Started)\r\n");
        passed++;
    } else {
        printStr("[Test 1] FAIL: Hardware PnP DevNode Tree (Nodes=");
        printDec(tree.totalDevNodes);
        printStr(" PCI=");
        printDec(tree.pciDevNodes);
        printStr(" e1000=");
        printDec(e1000NodeId);
        printStr(" nvme=");
        printDec(nvmeNodeId);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: 3-Layer WDM Device Stack (UpperFilter -> FDO -> PDO) & Unwinding
    // ------------------------------------------------------------------------
    micant::abi::MicaIoPnpPoAuditReply ioRep{};
    micant::abi::MicaDeviceIoControlReq ioReq{};
    copyAscii(ioReq.deviceName, "\\Device\\MicaDiag", sizeof(ioReq.deviceName));
    ioReq.ioControlCode = micant::abi::MICA_IOCTL_DIAG_IO_PNP_PO_AUDIT;
    ioReq.outputLength  = sizeof(ioRep);
    ioReq.outputPtr     = reinterpret_cast<uint64_t>(&ioRep);
    int32_t diagOk = DeviceIoControlMica(&ioReq);

    if (diagOk != 0 &&
        ioRep.magic == 0x494F3533u &&
        ioRep.stackDepthVerified == 3u &&
        ioRep.topDownOrderOk == 1u &&
        ioRep.bottomUpUnwindOk == 1u &&
        ioRep.moreProcessingOk == 1u &&
        ioRep.skipLocationOk == 1u &&
        ioRep.irpAllocFreeOk == 1u &&
        ioRep.detachCleanupOk == 1u &&
        ioRep.dispatchTraceMask == 0x00030201u &&
        ioRep.unwindTraceMask == 0x00000302u &&
        ioRep.exportsTested == 14u) {
        printStr("[Test 2] PASS: 3-Layer WDM Stack (Depth=3 Dispatch=0x");
        printHex(ioRep.dispatchTraceMask, 6);
        printStr(" Unwind=0x");
        printHex(ioRep.unwindTraceMask, 4);
        printStr(" MORE_PROC=OK SkipLoc=OK Exports=14)\r\n");
        passed++;
    } else {
        printStr("[Test 2] FAIL: 3-Layer WDM Stack (ok=");
        printDec(static_cast<uint32_t>(diagOk));
        printStr(" depth=");
        printDec(ioRep.stackDepthVerified);
        printStr(" disp=0x");
        printHex(ioRep.dispatchTraceMask, 6);
        printStr(" unw=0x");
        printHex(ioRep.unwindTraceMask, 4);
        printStr(" mp=");
        printDec(ioRep.moreProcessingOk);
        printStr(" exp=");
        printDec(ioRep.exportsTested);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Plug & Play IRP Lifecycle across 3-Layer Stack
    // ------------------------------------------------------------------------
    micant::abi::MicaIoPnpPoScaleTelemetry tel1{};
    bool q1 = (QueryIoPnpPoTelemetryMica(&tel1, nullptr) != 0);
    if (q1 &&
        ioRep.pnpStartOk == 1u &&
        ioRep.pnpQueryIdOk == 1u &&
        ioRep.pnpQueryRelOk == 1u &&
        ioRep.pnpRemoveOk == 1u &&
        tel1.pnpIrpsDispatched > tel0.pnpIrpsDispatched &&
        tel1.ioLayeredIrpsCalled >= tel0.ioLayeredIrpsCalled + 15u &&
        tel1.ioCompletionsUnwound >= tel0.ioCompletionsUnwound + 6u &&
        tel1.pnpAttachedFilters == 0u) {
        printStr("[Test 3] PASS: PnP IRP Lifecycle (START/QID/QREL/QREM/REM | PnPIrps=");
        printDec(tel1.pnpIrpsDispatched);
        printStr(" Layered=");
        printDec(tel1.ioLayeredIrpsCalled);
        printStr(" Unwound=");
        printDec(tel1.ioCompletionsUnwound);
        printStr(")\r\n");
        passed++;
    } else {
        printStr("[Test 3] FAIL: PnP IRP Lifecycle (start=");
        printDec(ioRep.pnpStartOk);
        printStr(" qid=");
        printDec(ioRep.pnpQueryIdOk);
        printStr(" qrel=");
        printDec(ioRep.pnpQueryRelOk);
        printStr(" rem=");
        printDec(ioRep.pnpRemoveOk);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Power Manager (Po): S-States, PoCallDriver D0->D3->D0 & ExecState
    // ------------------------------------------------------------------------
    uint32_t prev1 = SetThreadExecutionState(
        micant::abi::MICA_ES_CONTINUOUS |
        micant::abi::MICA_ES_SYSTEM_REQUIRED |
        micant::abi::MICA_ES_DISPLAY_REQUIRED
    );
    micant::abi::MicaIoPnpPoScaleTelemetry telExecOn{};
    bool execOnOk = (prev1 != 0u && QueryIoPnpPoTelemetryMica(&telExecOn, nullptr) != 0 &&
                     telExecOn.poSystemRequiredRefs == 1u && telExecOn.poDisplayRequiredRefs == 1u);

    uint32_t prev2 = SetThreadExecutionState(micant::abi::MICA_ES_CONTINUOUS);
    micant::abi::MicaIoPnpPoScaleTelemetry telExecOff{};
    bool execOffOk = ((prev2 & micant::abi::MICA_ES_SYSTEM_REQUIRED) != 0u &&
                      (prev2 & micant::abi::MICA_ES_DISPLAY_REQUIRED) != 0u &&
                      QueryIoPnpPoTelemetryMica(&telExecOff, nullptr) != 0 &&
                      telExecOff.poSystemRequiredRefs == 0u && telExecOff.poDisplayRequiredRefs == 0u);

    // Spawn child process that acquires ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED and exits without clearing!
    wchar_t childCmd[] = L"C:\\Windows\\System32\\win32_io_pnp_po_test.exe --po-child";
    ProcessInformation pi{};
    uint32_t childExit = 99u;
    bool childCleanupOk = false;
    if (CreateProcessW(L"C:\\Windows\\System32\\win32_io_pnp_po_test.exe", childCmd,
                       nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi) != 0) {
        uint32_t waitRes = WaitForSingleObject(pi.hProcess, INFINITE_MS);
        (void)GetExitCodeProcess(pi.hProcess, &childExit);
        if (pi.hThread)  CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
        micant::abi::MicaIoPnpPoScaleTelemetry telPostChild{};
        if (waitRes == WAIT_OBJECT_0_VAL && childExit == 0u &&
            QueryIoPnpPoTelemetryMica(&telPostChild, nullptr) != 0 &&
            telPostChild.poSystemRequiredRefs == 0u && telPostChild.poDisplayRequiredRefs == 0u) {
            childCleanupOk = true;
        }
    }

    if (ioRep.poSetD3Ok == 1u && ioRep.poSetD0Ok == 1u &&
        ioRep.finalPowerStateTrace == 0x00010401ULL &&
        (tel1.poSupportedSStatesMask & 1u) != 0u &&
        (tel1.poSupportedSStatesMask & (1u << 5)) != 0u &&
        execOnOk && execOffOk && childCleanupOk) {
        printStr("[Test 4] PASS: Power Manager (Po SStates=0x");
        printHex(tel1.poSupportedSStatesMask, 2);
        printStr(" PoTrace=0x");
        printHex(ioRep.finalPowerStateTrace, 6);
        printStr(" ExecState Refcount+ChildExit=0-Leak)\r\n");
        passed++;
    } else {
        printStr("[Test 4] FAIL: Power Manager (d3=");
        printDec(ioRep.poSetD3Ok);
        printStr(" d0=");
        printDec(ioRep.poSetD0Ok);
        printStr(" on=");
        printDec(execOnOk ? 1u : 0u);
        printStr(" off=");
        printDec(execOffOk ? 1u : 0u);
        printStr(" child=");
        printDec(childCleanupOk ? 1u : 0u);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Live Hardware PCIe PMCSR D0 -> D3hot -> D0 on Intel e1000e + NVMe Guard
    // ------------------------------------------------------------------------
    uint32_t actualD3   = 0u;
    uint32_t actualD0   = 0u;
    uint32_t nvmeActual = 0u;
    int32_t  okD3       = RequestDevicePowerStateMica(e1000NodeId, micant::abi::MICA_POWER_DEVICE_D3, &actualD3);
    int32_t  okD0       = RequestDevicePowerStateMica(e1000NodeId, micant::abi::MICA_POWER_DEVICE_D0, &actualD0);
    int32_t  okNvmeD3   = RequestDevicePowerStateMica(nvmeNodeId, micant::abi::MICA_POWER_DEVICE_D3, &nvmeActual);
    uint32_t nvmeErr    = GetLastError();

    if (okD3 != 0 && actualD3 == micant::abi::MICA_POWER_DEVICE_D3 &&
        okD0 != 0 && actualD0 == micant::abi::MICA_POWER_DEVICE_D0 &&
        okNvmeD3 == 0 && nvmeErr == 5u && nvmeActual == micant::abi::MICA_POWER_DEVICE_D0) {
        printStr("[Test 5] PASS: Hardware PCIe PMCSR (e1000e 8086:10D3 D0->D3hot(4)->D0(1) Verified | NVMe D3 Guard=ERR_ACCESS_DENIED)\r\n");
        passed++;
    } else {
        printStr("[Test 5] FAIL: Hardware PCIe PMCSR (okD3=");
        printDec(static_cast<uint32_t>(okD3));
        printStr(" aD3=");
        printDec(actualD3);
        printStr(" okD0=");
        printDec(static_cast<uint32_t>(okD0));
        printStr(" aD0=");
        printDec(actualD0);
        printStr(" nvmeGuard=");
        printDec(static_cast<uint32_t>(okNvmeD3));
        printStr(" err=");
        printDec(nvmeErr);
        printStr(")\r\n");
    }

    // Capture PFN baseline RIGHT BEFORE dynamically loading fltmgr.sys (for Test 8 exact 0-PFN-leak check!)
    micant::abi::MicaHmbMmTelemetry mmBeforeFlt{};
    (void)QueryHmbMmTelemetryMica(&mmBeforeFlt);

    // ------------------------------------------------------------------------
    // Test 6: Dynamic Ring-0 fltmgr.sys Load (KASLR) + Altitude Sandwich on NTFS 3.1
    // ------------------------------------------------------------------------
    int32_t fltLoaded = LoadDriverMica("\\Windows\\System32\\drivers\\fltmgr.sys", "fltmgr.sys");
    micant::abi::MicaFltMgrAuditReply fltArm{};
    int32_t armOk = (fltLoaded != 0) ? sendFltMgrAction(1u, fltArm) : 0;

    uint32_t ntfsReadBytes = 0u;
    char ntfsBuf[128]{};
    void* hIni = CreateFileW(L"C:\\MicaNT\\system.ini", GENERIC_READ_VAL, 1u, nullptr, OPEN_EXISTING_VAL, 0x80u, nullptr);
    if (hIni != reinterpret_cast<void*>(-1)) {
        (void)ReadFile(hIni, ntfsBuf, sizeof(ntfsBuf) - 1u, &ntfsReadBytes, nullptr);
        CloseHandle(hIni);
    }

    micant::abi::MicaFltMgrAuditReply fltStat1{};
    int32_t qFlt1 = sendFltMgrAction(2u, fltStat1);
    bool fltKaslrOk = (fltArm.driverSelfBaseVa > 0xFFFFFA8000000000ULL &&
                       fltArm.driverSelfBaseVa < 0xFFFFFA8002000000ULL);

    if (fltLoaded != 0 && armOk != 0 && qFlt1 != 0 &&
        fltArm.magic == 0x464D3533u && fltArm.filtersArmed == 2u && fltKaslrOk &&
        ntfsReadBytes > 0u &&
        fltStat1.preCreateHits >= 1u && fltStat1.postCreateHits >= 1u &&
        fltStat1.preReadHits >= 1u && fltStat1.postReadHits >= 1u &&
        fltStat1.preOrderOk == 1u && fltStat1.postOrderOk == 1u &&
        fltStat1.totalBytesObserved >= ntfsReadBytes) {
        printStr("[Test 6] PASS: Ring-0 fltmgr.sys @ 0x");
        printHex(fltArm.driverSelfBaseVa, 16);
        printStr(" (Alt 385k->320k Pre & 320k->385k Post | NTFS=");
        printDec(ntfsReadBytes);
        printStr("B)\r\n");
        passed++;
    } else {
        printStr("[Test 6] FAIL: Ring-0 fltmgr.sys (load=");
        printDec(static_cast<uint32_t>(fltLoaded));
        printStr(" arm=");
        printDec(fltArm.filtersArmed);
        printStr(" rd=");
        printDec(ntfsReadBytes);
        printStr(" preOrd=");
        printDec(fltStat1.preOrderOk);
        printStr(" postOrd=");
        printDec(fltStat1.postOrderOk);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Active Ring-0 Pre-Op Security Blocking + Dual-FS Ext4 Interception
    // ------------------------------------------------------------------------
    void* hBlocked = CreateFileW(L"C:\\MicaNT\\M53BlockedSecret.txt", GENERIC_READ_VAL, 1u, nullptr, OPEN_EXISTING_VAL, 0x80u, nullptr);
    uint32_t blockErr = GetLastError();
    if (hBlocked != reinterpret_cast<void*>(-1)) CloseHandle(hBlocked);

    uint32_t ext4ReadBytes = 0u;
    char ext4Buf[128]{};
    void* hExt4 = CreateFileW(L"E:\\hello_ext4.txt", GENERIC_READ_VAL, 1u, nullptr, OPEN_EXISTING_VAL, 0x80u, nullptr);
    if (hExt4 != reinterpret_cast<void*>(-1)) {
        (void)ReadFile(hExt4, ext4Buf, sizeof(ext4Buf) - 1u, &ext4ReadBytes, nullptr);
        CloseHandle(hExt4);
    }

    micant::abi::MicaFltMgrAuditReply fltStat2{};
    int32_t qFlt2 = sendFltMgrAction(2u, fltStat2);
    uint32_t myPid = GetCurrentProcessId();

    if (qFlt2 != 0 &&
        hBlocked == reinterpret_cast<void*>(-1) &&
        blockErr == 5u &&
        fltStat2.blockedCreates >= 1u &&
        fltStat2.lastBlockedPid == myPid &&
        ext4ReadBytes > 0u &&
        fltStat2.ext4Hits >= 2u) {
        printStr("[Test 7] PASS: Active FltMgr Security Block (Blocked=");
        printDec(fltStat2.blockedCreates);
        printStr(" PID=");
        printDec(fltStat2.lastBlockedPid);
        printStr(" Err=5) + Dual-FS Ext4 (Hits=");
        printDec(fltStat2.ext4Hits);
        printStr(" Read=");
        printDec(ext4ReadBytes);
        printStr("B)\r\n");
        passed++;
    } else {
        printStr("[Test 7] FAIL: FltMgr Block/Ext4 (blkErr=");
        printDec(blockErr);
        printStr(" blkCnt=");
        printDec(fltStat2.blockedCreates);
        printStr(" ext4Rd=");
        printDec(ext4ReadBytes);
        printStr(" ext4Hits=");
        printDec(fltStat2.ext4Hits);
        printStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Clean Disarm + Unload fltmgr.sys + Full Zero-Leak & PFN Audit
    // ------------------------------------------------------------------------
    micant::abi::MicaFltMgrAuditReply fltDisarm{};
    int32_t disarmOk = sendFltMgrAction(3u, fltDisarm);
    int32_t unloadOk = UnloadDriverMica("fltmgr.sys");

    micant::abi::MicaIoPnpPoScaleTelemetry telEnd{};
    micant::abi::MicaHmbMmTelemetry mmAfterFlt{};
    bool qEnd = (QueryIoPnpPoTelemetryMica(&telEnd, nullptr) != 0 &&
                 QueryHmbMmTelemetryMica(&mmAfterFlt) != 0);

    if (disarmOk != 0 && fltDisarm.filtersArmed == 0u && unloadOk != 0 && qEnd &&
        telEnd.wdkExportsTotal == 88u &&
        telEnd.fltRegisteredFilters == 0u &&
        telEnd.fltActiveFilters == 0u &&
        telEnd.fltAltitudeOrderViolations == 0u &&
        telEnd.pnpAttachedFilters == 0u &&
        telEnd.ioAllocatedIrpsActive == 0u &&
        telEnd.poSystemRequiredRefs == 0u &&
        telEnd.poDisplayRequiredRefs == 0u &&
        mmAfterFlt.pfnFreePages == mmBeforeFlt.pfnFreePages) {
        printStr("[Test 8] PASS: Zero-Leak & 88-WDK Audit (Flt=0/0 Viol=0 AttFlt=0 ActiveIrps=0 PoRefs=0/0 FreePFN=");
        printDec(mmAfterFlt.pfnFreePages);
        printStr(")\r\n");
        passed++;
    } else {
        printStr("[Test 8] FAIL: Zero-Leak Audit (dis=");
        printDec(static_cast<uint32_t>(disarmOk));
        printStr(" unl=");
        printDec(static_cast<uint32_t>(unloadOk));
        printStr(" wdk=");
        printDec(telEnd.wdkExportsTotal);
        printStr(" flt=");
        printDec(telEnd.fltRegisteredFilters);
        printStr(" pfn=");
        printDec(mmAfterFlt.pfnFreePages);
        printStr("/");
        printDec(mmBeforeFlt.pfnFreePages);
        printStr(")\r\n");
    }

    printStr("======================================================================\r\n");
    printStr("  Milestone 53 Io/PnP/Po/FltMgr Suite: ");
    printDec(passed);
    printStr("/");
    printDec(total);
    printStr(passed == total ? " ALL PASS!\r\n" : " FAILED!\r\n");
    printStr("======================================================================\r\n");
    flushLine();
    ExitProcess(passed == total ? 0u : 1u);
}
