/**
 * @file xperf_app.cpp
 * @brief Sovereign Ring-3 Windows Performance Analyzer Trace Controller (xperf.exe) for MicaNT System32.
 *
 * ZERO direct syscall instructions — strictly KERNEL32.dll + ADVAPI32.dll dynamic PE32+ IAT!
 * Queries live Ring-0 ETW trace sessions (NT Kernel Logger + dynamic sessions), providers,
 * WDK Ps/Image notify callback telemetry, and Dbgk/MDMP diagnostics directly from ntoskrnl.exe.
 *
 * Clean-Room ISO C++23. Freestanding. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dbg_etw.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     QueryDbgTelemetryMica(micant::abi::MicaDbgTelemetry* outTel) noexcept;

__declspec(dllimport) uint32_t    QueryAllTracesW(micant::abi::MicaEtwSessionInfo* outArr, uint32_t cap, uint32_t* outCnt) noexcept;
__declspec(dllimport) uint32_t    QueryEtwTelemetryMica(micant::abi::MicaEtwTelemetry* outTel) noexcept;

void WinMainEntry() noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

} // extern "C"

namespace {

void* g_hOut = nullptr;

void outStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    uint32_t len = 0u;
    while (s[len]) ++len;
    if (len > 0u) {
        uint32_t wr = 0u;
        WriteFile(g_hOut, s, len, &wr, nullptr);
    }
}

void outDec(uint64_t v) noexcept {
    char buf[24]{};
    int pos = 0;
    if (v == 0ULL) {
        buf[pos++] = '0';
    } else {
        char rev[24]{};
        int r = 0;
        while (v > 0ULL) { rev[r++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
        while (r > 0) buf[pos++] = rev[--r];
    }
    buf[pos] = '\0';
    outStr(buf);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    outStr("MicaNT Performance Analyzer / ETW Trace Controller (xperf.exe, 0-Syscall IAT)\r\n");

    micant::abi::MicaEtwSessionInfo sessions[8]{};
    uint32_t sessCount = 0u;
    uint32_t qErr = QueryAllTracesW(sessions, 8u, &sessCount);

    micant::abi::MicaEtwTelemetry etwTel{};
    (void)QueryEtwTelemetryMica(&etwTel);

    micant::abi::MicaDbgTelemetry dbgTel{};
    (void)QueryDbgTelemetryMica(&dbgTel);

    outStr("Active ETW Trace Sessions: ");
    outDec(sessCount);
    outStr(" | Providers=");
    outDec(etwTel.activeProviders);
    outStr(" (K=");
    outDec(etwTel.activeKernelProviders);
    outStr(", U=");
    outDec(etwTel.activeUserProviders);
    outStr(") | Events=");
    outDec(etwTel.totalEventsEmitted);
    outStr("\r\n");

    if (qErr == 0u) {
        for (uint32_t i = 0; i < sessCount && i < 8u; ++i) {
            outStr("  [Session #");
            outDec(sessions[i].sessionId);
            outStr("] Name='");
            outStr(sessions[i].sessionName);
            outStr("' OwnerPID=");
            outDec(sessions[i].ownerPid);
            outStr(" Written=");
            outDec(sessions[i].eventsWritten);
            outStr(" Buffered=");
            outDec(sessions[i].bufferedEvents);
            outStr(" Providers=");
            outDec(sessions[i].enabledProviderCount);
            outStr("\r\n");
        }
    }

    outStr("Kernel Telemetry: PsNotifyCbs=");
    outDec(etwTel.activePsNotifyCbs);
    outStr(" ImgNotifyCbs=");
    outDec(etwTel.activeImgNotifyCbs);
    outStr(" | Kd=");
    outStr(dbgTel.kdDebuggerEnabled ? "Enabled" : "Off");
    outStr(" Minidumps=");
    outDec(dbgTel.totalMinidumpsWritten);
    outStr("\r\n");

    ExitProcess((qErr == 0u && sessCount >= 1u) ? 0u : 1u);
}
