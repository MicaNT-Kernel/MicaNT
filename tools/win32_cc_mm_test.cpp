/**
 * @file win32_cc_mm_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Unified Cache Manager (Cc) & Coherent
 *        Memory-Mapped File (Cc <-> Mm) Hardware Verification Suite (Milestone 55).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Cached Write-Back (0 Disk Writes) + FlushFileBuffers + FILE_FLAG_WRITE_THROUGH.
 *   Test 2: Cc Sequential Read-Ahead Prefetch & Zero-I/O Cache-Hit Verification (16 KiB).
 *   Test 3: Single-PFN Cc <-> Mm Coherency (MapViewOfFile <-> ReadFile / WriteFile + Purge Guard).
 *   Test 4: Cross-Process Isolated-CR3 File-Backed Coherency + FlushViewOfFile Cold Persistence.
 *   Test 5: Background CcLazyWriter Sweep + CcPurgeCacheSection Cold NVMe NTFS 3.1 Re-Read.
 *   Test 6: Dual-FS Cc <-> Mm Coherency & FlushViewOfFile on Writable AHCI Linux Ext4 (E:\).
 *   Test 7: 100-Export Ring-0 WDK Cc* Audit (\Device\MicaDiag IOCTL 0x00220070 — all 10 Cc* exports).
 *   Test 8: Zero-Leak Unified Cache, BCB Pin, Coherent Section & 100-WDK Telemetry Audit.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cc.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/mm.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ_FL         = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE_FL        = 0x40000000u;
static constexpr uint32_t FILE_SHARE_RW_FL        = 0x00000003u;
static constexpr uint32_t CREATE_ALWAYS_FL        = 2u;
static constexpr uint32_t OPEN_EXISTING_FL        = 3u;
static constexpr uint32_t FILE_ATTR_NORMAL_FL     = 0x00000080u;
static constexpr uint32_t PAGE_READWRITE_FL       = 0x04u;
static constexpr uint32_t FILE_MAP_ALL_ACCESS_FL  = 0x000F001Fu;

struct Win32StartupInfoW {
    uint32_t cb;
    uint32_t pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, cbReserved2;
    uint32_t pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* buf, uint32_t len, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* outWr, void* ov) noexcept;
__declspec(dllimport) int32_t     FlushFileBuffers(void* hFile) noexcept;
__declspec(dllimport) uint32_t    SetFilePointer(void* hFile, int32_t distLo, int32_t* distHi, uint32_t method) noexcept;
__declspec(dllimport) int32_t     DeleteFileW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       CreateFileMappingW(void* hFile, void* sa, uint32_t flProt, uint32_t hi, uint32_t lo, const wchar_t* name) noexcept;
__declspec(dllimport) void*       MapViewOfFile(void* hMap, uint32_t access, uint32_t offHi, uint32_t offLo, size_t bytes) noexcept;
__declspec(dllimport) int32_t     FlushViewOfFile(const void* lpBaseAddress, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t     UnmapViewOfFile(const void* lpBaseAddress) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, Win32StartupInfoW* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMs) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t     QueryCcTelemetryMica(micant::abi::MicaCcTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     ControlCacheMica(micant::abi::MicaCcControlReq* req) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

} // extern "C"

namespace {

inline void* invalidHandle() noexcept {
    return reinterpret_cast<void*>(static_cast<uintptr_t>(-1));
}

inline bool validHandle(void* h) noexcept {
    return h != nullptr && h != invalidHandle();
}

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
    char tmp[24]{};
    size_t n = 0;
    if (v == 0) { tmp[n++] = '0'; }
    else {
        char rev[24]{};
        size_t rn = 0;
        while (v > 0 && rn < 22) { rev[rn++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
        while (rn > 0) tmp[n++] = rev[--rn];
    }
    tmp[n] = '\0';
    printStr(tmp);
}

bool bytesEq(const void* a, const void* b, size_t n) noexcept {
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = static_cast<const uint8_t*>(b);
    for (size_t i = 0; i < n; ++i) {
        if (pa[i] != pb[i]) return false;
    }
    return true;
}

void copyBytes(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

bool strContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

void copyAscii(char* dst, const char* src, size_t cap) noexcept {
    size_t i = 0;
    if (src) { while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; } }
    dst[i] = '\0';
}

alignas(4096) uint8_t g_pageBuf[16384]{};
alignas(4096) uint8_t g_readBuf[4096]{};

void runWorkerMode() noexcept {
    const wchar_t* xPath = L"C:\\MicaNT\\m55_xproc.dat";
    void* hF = CreateFileW(xPath, GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, OPEN_EXISTING_FL, FILE_ATTR_NORMAL_FL, nullptr);
    if (!validHandle(hF)) ExitProcess(0x55E1u);

    uint8_t rb[32]{};
    uint32_t nr = 0;
    if (!ReadFile(hF, rb, 16u, &nr, nullptr) || nr < 15u || !bytesEq(rb, "PARENT-CR3-MSG!", 15u)) {
        CloseHandle(hF);
        ExitProcess(0x55E2u);
    }

    void* hMap = CreateFileMappingW(hF, nullptr, PAGE_READWRITE_FL, 0, 4096u, nullptr);
    if (!hMap) { CloseHandle(hF); ExitProcess(0x55E3u); }
    auto* view = static_cast<uint8_t*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS_FL, 0, 0, 4096u));
    if (!view) { CloseHandle(hMap); CloseHandle(hF); ExitProcess(0x55E4u); }

    if (!bytesEq(view, "PARENT-CR3-MSG!", 15u)) {
        UnmapViewOfFile(view); CloseHandle(hMap); CloseHandle(hF);
        ExitProcess(0x55E5u);
    }

    const char reply[16] = "CHILD-CR3-FLUSH";
    copyBytes(view, reply, 16u);
    int32_t flOk = FlushViewOfFile(view, 4096u);
    UnmapViewOfFile(view);
    CloseHandle(hMap);
    CloseHandle(hF);
    ExitProcess(flOk ? 0x5504u : 0x55E6u);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    const char* cmd = GetCommandLineA();
    if (cmd && strContains(cmd, "/worker")) {
        runWorkerMode();
    }

    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("======================================================================\r\n");
    printStr("  MicaNT Milestone 55: 100% Clean-Room NT x64 Unified Cache Manager   \r\n");
    printStr("  (Cc VACB + Single-PFN Cc<->Mm Coherency + 100-Export WDK | 0-Sysc)  \r\n");
    printStr("======================================================================\r\n");

    uint32_t passed = 0u;
    const uint32_t total = 8u;

    // ------------------------------------------------------------------------
    // Test 1: Cached Write-Back (0 Disk Writes) + FlushFileBuffers + WRITE_THROUGH
    // ------------------------------------------------------------------------
    {
        const wchar_t* p1 = L"C:\\MicaNT\\m55_t1.dat";
        const wchar_t* pWt = L"C:\\MicaNT\\m55_t1_wt.dat";
        void* h1 = CreateFileW(p1, GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr);
        micant::abi::MicaCcTelemetry t0{}, tDirty{}, tFlush{}, tWt{};
        bool q0 = (QueryCcTelemetryMica(&t0) != 0);

        memset(g_pageBuf, 0x5Au, 4096u);
        uint32_t nw = 0;
        int32_t wOk = validHandle(h1) ? WriteFile(h1, g_pageBuf, 4096u, &nw, nullptr) : 0;
        (void)QueryCcTelemetryMica(&tDirty);

        int32_t flOk = validHandle(h1) ? FlushFileBuffers(h1) : 0;
        (void)QueryCcTelemetryMica(&tFlush);
        if (validHandle(h1)) CloseHandle(h1);

        void* hWt = CreateFileW(pWt, GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL,
                                FILE_ATTR_NORMAL_FL | micant::abi::MICA_FILE_FLAG_WRITE_THROUGH, nullptr);
        uint32_t nw2 = 0;
        int32_t wtOk = validHandle(hWt) ? WriteFile(hWt, "WRITE-THROUGH-55", 16u, &nw2, nullptr) : 0;
        (void)QueryCcTelemetryMica(&tWt);
        if (validHandle(hWt)) CloseHandle(hWt);

        DeleteFileW(p1);
        DeleteFileW(pWt);

        if (q0 && t0.magic == micant::abi::MICA_CC_55_MAGIC &&
            wOk != 0 && nw == 4096u &&
            tDirty.dirtyPagesActive >= 1u &&
            tDirty.diskWritesIssued == t0.diskWritesIssued &&
            flOk != 0 && tFlush.dirtyPagesActive == 0u &&
            tFlush.explicitFlushes > tDirty.explicitFlushes &&
            tFlush.diskWritesIssued > tDirty.diskWritesIssued &&
            wtOk != 0 && nw2 == 16u &&
            tWt.ccWriteThroughs > tFlush.ccWriteThroughs &&
            tWt.dirtyPagesActive == 0u &&
            tWt.diskWritesIssued > tFlush.diskWritesIssued) {
            printStr("[Test 1] PASS: Cached Write-Back (0 DiskWr->Dirty=1) + FlushFileBuffers + FILE_FLAG_WRITE_THROUGH\r\n");
            passed++;
        } else {
            printStr("[Test 1] FAIL: WriteBack/WT (dirty=");
            printDec(tDirty.dirtyPagesActive);
            printStr(" dw0="); printDec(t0.diskWritesIssued);
            printStr(" dwD="); printDec(tDirty.diskWritesIssued);
            printStr(" dwF="); printDec(tFlush.diskWritesIssued);
            printStr(" wt=");  printDec(tWt.ccWriteThroughs);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 2: Sequential Read-Ahead Prefetch & Zero-I/O Cache Hits (16 KiB)
    // ------------------------------------------------------------------------
    {
        const wchar_t* pRa = L"C:\\MicaNT\\m55_ra.dat";
        void* hRa = CreateFileW(pRa, GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr);
        for (uint32_t pg = 0; pg < 4u; ++pg) {
            memset(g_pageBuf + pg * 4096u, static_cast<int>(0xA0u + pg), 4096u);
        }
        uint32_t nw = 0;
        int32_t wOk = validHandle(hRa) ? WriteFile(hRa, g_pageBuf, 16384u, &nw, nullptr) : 0;
        int32_t flOk = validHandle(hRa) ? FlushFileBuffers(hRa) : 0;

        micant::abi::MicaCcControlReq purgeReq{};
        purgeReq.op = micant::abi::MICA_CC_CTRL_PURGE_FILE_HANDLE;
        purgeReq.fileHandle = reinterpret_cast<uint64_t>(hRa);
        int32_t pOk = validHandle(hRa) ? ControlCacheMica(&purgeReq) : 0;

        uint32_t seek0 = validHandle(hRa) ? SetFilePointer(hRa, 0, nullptr, micant::abi::MICA_FILE_BEGIN) : 0xFFFFFFFFu;
        micant::abi::MicaCcTelemetry tPre{}, tPost{};
        (void)QueryCcTelemetryMica(&tPre);

        bool seqMatch = (wOk != 0 && nw == 16384u && flOk != 0 && pOk != 0 && seek0 == 0u);
        for (uint32_t pg = 0; pg < 4u && seqMatch; ++pg) {
            uint32_t nr = 0;
            if (!ReadFile(hRa, g_readBuf, 4096u, &nr, nullptr) || nr != 4096u ||
                g_readBuf[0] != static_cast<uint8_t>(0xA0u + pg) ||
                g_readBuf[4095] != static_cast<uint8_t>(0xA0u + pg)) {
                seqMatch = false;
            }
        }
        (void)QueryCcTelemetryMica(&tPost);
        if (validHandle(hRa)) CloseHandle(hRa);
        DeleteFileW(pRa);

        uint32_t dPf = tPost.readAheadPrefetches - tPre.readAheadPrefetches;
        uint32_t dRaHits = tPost.readAheadHits - tPre.readAheadHits;
        uint32_t dHits = tPost.ccReadHits - tPre.ccReadHits;
        if (seqMatch && dPf >= 2u && dRaHits >= 2u && dHits >= 2u) {
            printStr("[Test 2] PASS: Sequential Read-Ahead (16 KiB | Prefetches=");
            printDec(dPf);
            printStr(" RaHits=");
            printDec(dRaHits);
            printStr(" CcHits=");
            printDec(dHits);
            printStr(")\r\n");
            passed++;
        } else {
            printStr("[Test 2] FAIL: ReadAhead (match=");
            printDec(seqMatch ? 1u : 0u);
            printStr(" pf="); printDec(dPf);
            printStr(" rah="); printDec(dRaHits);
            printStr(" h="); printDec(dHits);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 3: Single-PFN Cc <-> Mm Coherency (MapViewOfFile <-> ReadFile/WriteFile)
    // ------------------------------------------------------------------------
    {
        const wchar_t* pCoh = L"C:\\MicaNT\\m55_coh.dat";
        void* hF = CreateFileW(pCoh, GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr);
        memset(g_pageBuf, 0, 4096u);
        copyBytes(g_pageBuf, "INIT-CC55-DATA!", 15u);
        uint32_t nw = 0;
        (void)WriteFile(hF, g_pageBuf, 4096u, &nw, nullptr);

        void* hMap = CreateFileMappingW(hF, nullptr, PAGE_READWRITE_FL, 0, 4096u, nullptr);
        auto* view = hMap ? static_cast<uint8_t*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS_FL, 0, 0, 4096u)) : nullptr;

        bool stepA = (view != nullptr && bytesEq(view, "INIT-CC55-DATA!", 15u));

        // Purge MUST be rejected while Mm Section is actively bound to the SHARED_CACHE_MAP!
        micant::abi::MicaCcControlReq badPurge{};
        badPurge.op = micant::abi::MICA_CC_CTRL_PURGE_FILE_HANDLE;
        badPurge.fileHandle = reinterpret_cast<uint64_t>(hF);
        int32_t purgeBlocked = (ControlCacheMica(&badPurge) == 0) ? 1 : 0;

        // Mutate through Ring-3 mapped pointer -> ReadFile must observe immediately with 0 disk reads!
        if (view) copyBytes(view, "MM-MAPPED-EDIT!", 15u);
        micant::abi::MicaCcTelemetry tPreR{}, tPostR{};
        (void)QueryCcTelemetryMica(&tPreR);
        (void)SetFilePointer(hF, 0, nullptr, micant::abi::MICA_FILE_BEGIN);
        uint32_t nr = 0;
        memset(g_readBuf, 0, 64u);
        int32_t rOk = ReadFile(hF, g_readBuf, 32u, &nr, nullptr);
        (void)QueryCcTelemetryMica(&tPostR);
        bool stepB = (rOk != 0 && nr == 32u && bytesEq(g_readBuf, "MM-MAPPED-EDIT!", 15u) &&
                      tPostR.diskReadsIssued == tPreR.diskReadsIssued &&
                      tPostR.ccReadHits > tPreR.ccReadHits);

        // WriteFile -> Ring-3 mapped pointer must IMMEDIATELY reflect new bytes with 0 syscalls!
        (void)SetFilePointer(hF, 0, nullptr, micant::abi::MICA_FILE_BEGIN);
        uint32_t nw2 = 0;
        int32_t w2Ok = WriteFile(hF, "CC-WRITE-LIVE!!", 15u, &nw2, nullptr);
        bool stepC = (w2Ok != 0 && nw2 == 15u && view != nullptr && bytesEq(view, "CC-WRITE-LIVE!!", 15u));

        if (view) UnmapViewOfFile(view);
        if (hMap) CloseHandle(hMap);
        if (validHandle(hF)) CloseHandle(hF);
        DeleteFileW(pCoh);

        if (stepA && stepB && stepC && purgeBlocked) {
            printStr("[Test 3] PASS: Single-PFN Cc<->Mm Coherency (Map->ReadFile 0-DiskIO + WriteFile->Map Live + PurgeGuard)\r\n");
            passed++;
        } else {
            printStr("[Test 3] FAIL: Cc<->Mm Coherency (A=");
            printDec(stepA ? 1u : 0u);
            printStr(" B="); printDec(stepB ? 1u : 0u);
            printStr(" C="); printDec(stepC ? 1u : 0u);
            printStr(" pg="); printDec(static_cast<uint32_t>(purgeBlocked));
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 4: Cross-Process Isolated-CR3 File-Backed Coherency + FlushViewOfFile
    // ------------------------------------------------------------------------
    {
        const wchar_t* pX = L"C:\\MicaNT\\m55_xproc.dat";
        void* hF = CreateFileW(pX, GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr);
        memset(g_pageBuf, 0, 4096u);
        uint32_t nw = 0;
        (void)WriteFile(hF, g_pageBuf, 4096u, &nw, nullptr);

        void* hMap = CreateFileMappingW(hF, nullptr, PAGE_READWRITE_FL, 0, 4096u, nullptr);
        auto* view = hMap ? static_cast<uint8_t*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS_FL, 0, 0, 4096u)) : nullptr;
        if (view) copyBytes(view, "PARENT-CR3-MSG!", 15u);

        micant::abi::MicaCcTelemetry tPreVf{};
        (void)QueryCcTelemetryMica(&tPreVf);

        Win32StartupInfoW si{};
        si.cb = sizeof(si);
        ProcessInformation pi{};
        wchar_t wCmd[] = L"win32_cc_mm_test.exe /worker";
        int32_t spOk = CreateProcessW(L"\\Windows\\System32\\win32_cc_mm_test.exe", wCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, &si, &pi);
        uint32_t childExit = 0u;
        if (spOk != 0 && pi.hProcess) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        bool parentSawChildLive = (view != nullptr && bytesEq(view, "CHILD-CR3-FLUSH", 15u));
        if (view) UnmapViewOfFile(view);
        if (hMap) CloseHandle(hMap);
        if (validHandle(hF)) CloseHandle(hF);

        micant::abi::MicaCcTelemetry tPostVf{};
        (void)QueryCcTelemetryMica(&tPostVf);

        // Cold NO_BUFFERING re-open off NVMe NTFS 3.1 to prove FlushViewOfFile persisted to disk!
        void* hCold = CreateFileW(pX, GENERIC_READ_FL, FILE_SHARE_RW_FL, nullptr, OPEN_EXISTING_FL,
                                  FILE_ATTR_NORMAL_FL | micant::abi::MICA_FILE_FLAG_NO_BUFFERING, nullptr);
        uint32_t nrCold = 0;
        memset(g_readBuf, 0, 64u);
        int32_t rCold = validHandle(hCold) ? ReadFile(hCold, g_readBuf, 32u, &nrCold, nullptr) : 0;
        if (validHandle(hCold)) CloseHandle(hCold);
        DeleteFileW(pX);

        bool coldPersisted = (rCold != 0 && nrCold == 32u && bytesEq(g_readBuf, "CHILD-CR3-FLUSH", 15u));
        if (spOk != 0 && childExit == 0x5504u && parentSawChildLive && coldPersisted &&
            tPostVf.viewFlushes > tPreVf.viewFlushes) {
            printStr("[Test 4] PASS: Cross-CR3 Coherent Section + FlushViewOfFile Cold NVMe Persistence (Child=0x5504)\r\n");
            passed++;
        } else {
            printStr("[Test 4] FAIL: Cross-CR3 (sp=");
            printDec(static_cast<uint32_t>(spOk));
            printStr(" exit="); printDec(childExit);
            printStr(" live="); printDec(parentSawChildLive ? 1u : 0u);
            printStr(" cold="); printDec(coldPersisted ? 1u : 0u);
            printStr(" vf=");   printDec(tPostVf.viewFlushes - tPreVf.viewFlushes);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 5: Background CcLazyWriter Sweep + CcPurgeCacheSection Cold Re-Read
    // ------------------------------------------------------------------------
    {
        const wchar_t* pLz = L"C:\\MicaNT\\m55_lazy.dat";
        void* hLz = CreateFileW(pLz, GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr);
        micant::abi::MicaCcTelemetry t0{}, tDirty{}, tSwept{}, tCold{};
        (void)QueryCcTelemetryMica(&t0);

        uint32_t nw = 0;
        (void)WriteFile(hLz, "LAZY-WRITER-M55!", 16u, &nw, nullptr);
        (void)QueryCcTelemetryMica(&tDirty);

        micant::abi::MicaCcControlReq lzReq{};
        lzReq.op = micant::abi::MICA_CC_CTRL_TRIGGER_LAZY_WRITE;
        lzReq.param = 1u;
        int32_t lzOk = ControlCacheMica(&lzReq);
        (void)QueryCcTelemetryMica(&tSwept);

        micant::abi::MicaCcControlReq prgReq{};
        prgReq.op = micant::abi::MICA_CC_CTRL_PURGE_FILE_HANDLE;
        prgReq.fileHandle = reinterpret_cast<uint64_t>(hLz);
        int32_t prgOk = ControlCacheMica(&prgReq);

        (void)SetFilePointer(hLz, 0, nullptr, micant::abi::MICA_FILE_BEGIN);
        uint32_t nr = 0;
        memset(g_readBuf, 0, 64u);
        int32_t rOk = ReadFile(hLz, g_readBuf, 16u, &nr, nullptr);
        (void)QueryCcTelemetryMica(&tCold);

        if (validHandle(hLz)) CloseHandle(hLz);
        DeleteFileW(pLz);

        if (nw == 16u && tDirty.dirtyPagesActive >= 1u &&
            tDirty.diskWritesIssued == t0.diskWritesIssued &&
            lzOk != 0 && lzReq.outValue >= 1u &&
            tSwept.lazyWriterSweeps > tDirty.lazyWriterSweeps &&
            tSwept.lazyWriterPagesFlushed > tDirty.lazyWriterPagesFlushed &&
            tSwept.dirtyPagesActive == 0u &&
            prgOk != 0 && tCold.purgeCalls > tSwept.purgeCalls &&
            rOk != 0 && nr == 16u && bytesEq(g_readBuf, "LAZY-WRITER-M55!", 16u) &&
            tCold.diskReadsIssued > tSwept.diskReadsIssued) {
            printStr("[Test 5] PASS: CcLazyWriter Sweep (Flushed=");
            printDec(lzReq.outValue);
            printStr(" Pg) + CcPurgeCacheSection Cold NVMe Readback\r\n");
            passed++;
        } else {
            printStr("[Test 5] FAIL: LazyWriter/Purge (lz=");
            printDec(static_cast<uint32_t>(lzOk));
            printStr(" out="); printDec(lzReq.outValue);
            printStr(" prg="); printDec(static_cast<uint32_t>(prgOk));
            printStr(" dr=");  printDec(tCold.diskReadsIssued - tSwept.diskReadsIssued);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 6: Dual-FS Cc <-> Mm Coherency on Writable AHCI Linux Ext4 (E:\)
    // ------------------------------------------------------------------------
    {
        const wchar_t* pE = L"E:\\m55_ext4_cc.dat";
        void* hE = CreateFileW(pE, GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr);
        memset(g_pageBuf, 0, 4096u);
        copyBytes(g_pageBuf, "EXT4-CC55-INIT!!", 16u);
        uint32_t nw = 0;
        int32_t wOk = validHandle(hE) ? WriteFile(hE, g_pageBuf, 4096u, &nw, nullptr) : 0;

        void* hMap = validHandle(hE) ? CreateFileMappingW(hE, nullptr, PAGE_READWRITE_FL, 0, 4096u, nullptr) : nullptr;
        auto* view = hMap ? static_cast<uint8_t*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS_FL, 0, 0, 4096u)) : nullptr;
        bool initMatch = (view != nullptr && bytesEq(view, "EXT4-CC55-INIT!!", 16u));

        if (view) copyBytes(view, "EXT4-MM-COHERENT", 16u);
        micant::abi::MicaCcTelemetry tPreE{}, tPostE{};
        (void)QueryCcTelemetryMica(&tPreE);
        (void)SetFilePointer(hE, 0, nullptr, micant::abi::MICA_FILE_BEGIN);
        uint32_t nr = 0;
        memset(g_readBuf, 0, 64u);
        int32_t rOk = ReadFile(hE, g_readBuf, 16u, &nr, nullptr);
        (void)QueryCcTelemetryMica(&tPostE);
        bool cohOk = (rOk != 0 && nr == 16u && bytesEq(g_readBuf, "EXT4-MM-COHERENT", 16u) &&
                      tPostE.diskReadsIssued == tPreE.diskReadsIssued);

        int32_t fvOk = view ? FlushViewOfFile(view, 4096u) : 0;
        if (view) UnmapViewOfFile(view);
        if (hMap) CloseHandle(hMap);
        if (validHandle(hE)) CloseHandle(hE);

        // Cold NO_BUFFERING re-read off Ext4 E:\ via ext4fs.sys
        void* hECold = CreateFileW(pE, GENERIC_READ_FL, FILE_SHARE_RW_FL, nullptr, OPEN_EXISTING_FL,
                                   FILE_ATTR_NORMAL_FL | micant::abi::MICA_FILE_FLAG_NO_BUFFERING, nullptr);
        uint32_t nrC = 0;
        memset(g_readBuf, 0, 64u);
        int32_t rC = validHandle(hECold) ? ReadFile(hECold, g_readBuf, 16u, &nrC, nullptr) : 0;
        if (validHandle(hECold)) CloseHandle(hECold);
        DeleteFileW(pE);

        bool ext4ColdOk = (rC != 0 && nrC == 16u && bytesEq(g_readBuf, "EXT4-MM-COHERENT", 16u));
        if (wOk != 0 && initMatch && cohOk && fvOk != 0 && ext4ColdOk) {
            printStr("[Test 6] PASS: Dual-FS Ext4 (E:\\) Cc<->Mm Coherency + FlushViewOfFile Cold Persistence\r\n");
            passed++;
        } else {
            printStr("[Test 6] FAIL: Ext4 Cc<->Mm (w=");
            printDec(static_cast<uint32_t>(wOk));
            printStr(" init="); printDec(initMatch ? 1u : 0u);
            printStr(" coh=");  printDec(cohOk ? 1u : 0u);
            printStr(" fv=");   printDec(static_cast<uint32_t>(fvOk));
            printStr(" cold="); printDec(ext4ColdOk ? 1u : 0u);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 7: 100-Export Ring-0 WDK Cc* Audit (\Device\MicaDiag IOCTL 0x00220070)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaCcAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq ioctl{};
        copyAscii(ioctl.deviceName, "\\Device\\MicaDiag", sizeof(ioctl.deviceName));
        ioctl.ioControlCode = micant::abi::MICA_IOCTL_DIAG_CC_WDK_AUDIT;
        ioctl.outputLength  = sizeof(rep);
        ioctl.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        int32_t okIoctl = DeviceIoControlMica(&ioctl);

        if (okIoctl != 0 &&
            rep.magic == micant::abi::MICA_CC_55_MAGIC &&
            rep.wdkExportsVerified == 10u &&
            rep.initOk == 1u && rep.copyWriteOk == 1u && rep.copyReadOk == 1u &&
            rep.pinOk == 1u && rep.dirtyPinOk == 1u && rep.flushOk == 1u &&
            rep.purgeOk == 1u && rep.uninitOk == 1u &&
            rep.bytesMatched == 1u && rep.readAheadGranularity == 16384u) {
            printStr("[Test 7] PASS: Ring-0 100-Export WDK Cc* Audit (10/10 Cc Exports: Init/Write/Pin/Dirty/Read/Flush/Purge/Uninit)\r\n");
            passed++;
        } else {
            printStr("[Test 7] FAIL: Ring-0 Cc WDK (ioctl=");
            printDec(static_cast<uint32_t>(okIoctl));
            printStr(" exp="); printDec(rep.wdkExportsVerified);
            printStr(" m=");   printDec(rep.bytesMatched);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak Unified Cache, BCB Pin, Coherent Section & 100-WDK Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaCcTelemetry telEnd{};
        bool qEnd = (QueryCcTelemetryMica(&telEnd) != 0);

        if (qEnd &&
            telEnd.magic == micant::abi::MICA_CC_55_MAGIC &&
            telEnd.wdkExportsTotal == 100u &&
            telEnd.activeCacheMaps == 0u &&
            telEnd.activeVacbPages == 0u &&
            telEnd.dirtyPagesActive == 0u &&
            telEnd.pinnedBcbsActive == 0u &&
            telEnd.sectionSharedMaps == 0u &&
            telEnd.pinCalls == telEnd.unpinCalls && telEnd.pinCalls >= 1u &&
            telEnd.coherentSectionAttaches == telEnd.coherentSectionDetaches &&
            telEnd.coherentSectionAttaches >= 4u) {
            printStr("[Test 8] PASS: Zero-Leak Cc/Mm Audit (Maps=0 Vacb=0 Dirty=0 Pins=0 Sec=");
            printDec(telEnd.coherentSectionAttaches);
            printStr("/");
            printDec(telEnd.coherentSectionDetaches);
            printStr(" | 100 WDK Exports)\r\n");
            passed++;
        } else {
            printStr("[Test 8] FAIL: Zero-Leak (maps=");
            printDec(telEnd.activeCacheMaps);
            printStr(" vacb="); printDec(telEnd.activeVacbPages);
            printStr(" dirty="); printDec(telEnd.dirtyPagesActive);
            printStr(" pins="); printDec(telEnd.pinnedBcbsActive);
            printStr(" sec="); printDec(telEnd.coherentSectionAttaches);
            printStr("/"); printDec(telEnd.coherentSectionDetaches);
            printStr(" wdk="); printDec(telEnd.wdkExportsTotal);
            printStr(")\r\n");
        }
    }

    printStr("======================================================================\r\n");
    printStr("  Milestone 55 Unified Cache Manager (Cc/Mm) Suite: ");
    printDec(passed);
    printStr("/");
    printDec(total);
    printStr(passed == total ? " ALL PASS!\r\n" : " FAILED!\r\n");
    printStr("======================================================================\r\n");
    flushLine();

    ExitProcess(passed == total ? 0u : 1u);
}
