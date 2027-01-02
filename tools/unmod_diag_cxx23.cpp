// Unmodified Retail Standard-Toolchain C++23 Diagnostics, SCM & Console App (Milestone 70)
// Compiled with stock `clang++ -std=c++23 -O2 -static-libstdc++ -static-libgcc -Wl,-s -ldbghelp -ladvapi32`
// ZERO MicaNT headers, ZERO freestanding flags, ZERO custom syscalls!

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::atomic<int> g_ctrlHits{0};
std::atomic<DWORD> g_lastCtrlType{999};

BOOL WINAPI RetailCtrlHandler(DWORD dwCtrlType) {
    g_lastCtrlType.store(dwCtrlType, std::memory_order_release);
    g_ctrlHits.fetch_add(1, std::memory_order_acq_rel);
    return TRUE;
}

__attribute__((noinline)) int walkInner(int& outBacktraceCount, int& outWalkCount) {
    void* frames[12]{};
    ULONG hash = 0;
    USHORT bt = CaptureStackBackTrace(0, 12, frames, &hash);
    outBacktraceCount = static_cast<int>(bt);

    CONTEXT ctx{};
    RtlCaptureContext(&ctx);
    STACKFRAME64 sf{};
    int walked = 0;
    for (int i = 0; i < 12; ++i) {
        if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, GetCurrentProcess(), GetCurrentThread(),
                         &sf, &ctx, nullptr, SymFunctionTableAccess64, SymGetModuleBase64, nullptr)) {
            break;
        }
        if (sf.AddrPC.Offset != 0) ++walked;
    }
    outWalkCount = walked;
    return (bt >= 2 && hash != 0 && walked >= 2) ? 1 : 0;
}

__attribute__((noinline)) int walkOuter(int& outBt, int& outWalk) {
    volatile int anchor = 70;
    return walkInner(outBt, outWalk) + (anchor == 70 ? 0 : 1);
}

} // namespace

int main() {
    // ------------------------------------------------------------------
    // 1. dbghelp.dll: Symbols, Undecorator, StackWalk64 & MiniDumpWriteDump
    // ------------------------------------------------------------------
    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
    if (!SymInitialize(GetCurrentProcess(), nullptr, TRUE)) {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL SymInitialize\n";
        return 1;
    }

    alignas(SYMBOL_INFO) char symBuf[sizeof(SYMBOL_INFO) + 256]{};
    auto* si = reinterpret_cast<SYMBOL_INFO*>(symBuf);
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen   = 255;

    DWORD64 disp = 999;
    const DWORD64 pidFnVa = reinterpret_cast<DWORD64>(&GetCurrentProcessId);
    if (!SymFromAddr(GetCurrentProcess(), pidFnVa, &disp, si) ||
        disp != 0 || std::string(si->Name) != "GetCurrentProcessId") {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL SymFromAddr(GetCurrentProcessId) name=" << si->Name << "\n";
        SymCleanup(GetCurrentProcess());
        return 2;
    }

    alignas(SYMBOL_INFO) char symBuf2[sizeof(SYMBOL_INFO) + 256]{};
    auto* si2 = reinterpret_cast<SYMBOL_INFO*>(symBuf2);
    si2->SizeOfStruct = sizeof(SYMBOL_INFO);
    si2->MaxNameLen   = 255;
    if (!SymFromName(GetCurrentProcess(), "kernel32!GetCurrentProcessId", si2) ||
        si2->Address != pidFnVa) {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL SymFromName\n";
        SymCleanup(GetCurrentProcess());
        return 3;
    }

    char undec[128]{};
    if (UnDecorateSymbolName("?Dispatch@Kernel@MicaNT@@YAHXZ", undec, sizeof(undec), UNDNAME_COMPLETE) == 0 ||
        std::string(undec) != "MicaNT::Kernel::Dispatch(void)") {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL UnDecorate=" << undec << "\n";
        SymCleanup(GetCurrentProcess());
        return 4;
    }

    int btCnt = 0, walkCnt = 0;
    if (!walkOuter(btCnt, walkCnt)) {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL StackWalk bt=" << btCnt << " walk=" << walkCnt << "\n";
        SymCleanup(GetCurrentProcess());
        return 5;
    }

    // MiniDumpWriteDump -> real 5-stream Windows 'MDMP' file on C:\ NTFS 3.1
    const wchar_t* kDumpPath = L"C:\\Windows\\Minidump\\retail70.dmp";
    HANDLE hDmp = CreateFileW(kDumpPath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    bool mdmpOk = false;
    uint32_t mdmpStreams = 0;
    if (hDmp != INVALID_HANDLE_VALUE) {
        BOOL wrote = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), hDmp,
                                       MiniDumpNormal, nullptr, nullptr, nullptr);
        CloseHandle(hDmp);
        if (wrote) {
            HANDLE hRd = CreateFileW(kDumpPath, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hRd != INVALID_HANDLE_VALUE) {
                uint32_t hdr[8]{};
                DWORD nr = 0;
                if (ReadFile(hRd, hdr, sizeof(hdr), &nr, nullptr) && nr == sizeof(hdr)) {
                    mdmpStreams = hdr[2];
                    mdmpOk = (hdr[0] == 0x504D444Du && (hdr[1] & 0xFFFFu) == 0xA793u && mdmpStreams == 5u);
                }
                CloseHandle(hRd);
            }
        }
        DeleteFileW(kDumpPath);
    }
    SymCleanup(GetCurrentProcess());
    if (!mdmpOk) {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL MiniDumpWriteDump streams=" << mdmpStreams << "\n";
        return 6;
    }

    // ------------------------------------------------------------------
    // 2. advapi32.dll: Authentic Ring-0 Service Control Manager (SCM)
    // ------------------------------------------------------------------
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!hScm) {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL OpenSCManagerW\n";
        return 7;
    }
    SC_HANDLE hSvc = CreateServiceW(
        hScm, L"MicaRetailSvc70", L"MicaNT Retail Test Service",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, L"C:\\Windows\\System32\\svchost.exe",
        nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!hSvc) {
        CloseServiceHandle(hScm);
        std::cout << "[UNMOD_DIAG_CXX23] FAIL CreateServiceW\n";
        return 8;
    }

    SERVICE_STATUS ss{};
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    bool svcOk = StartServiceW(hSvc, 0, nullptr) &&
                 QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
                 ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId > 0 &&
                 ControlService(hSvc, SERVICE_CONTROL_PAUSE, &ss) && ss.dwCurrentState == SERVICE_PAUSED &&
                 ControlService(hSvc, SERVICE_CONTROL_CONTINUE, &ss) && ss.dwCurrentState == SERVICE_RUNNING &&
                 ControlService(hSvc, SERVICE_CONTROL_STOP, &ss) && ss.dwCurrentState == SERVICE_STOPPED;

    DWORD enumNeeded = 0, enumCount = 0;
    (void)EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER,
                                SERVICE_STATE_ALL, nullptr, 0, &enumNeeded, &enumCount, nullptr, nullptr);
    bool enumOk = false;
    if (enumNeeded > 0) {
        std::vector<uint8_t> buf(enumNeeded);
        if (EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER,
                                  SERVICE_STATE_ALL, buf.data(), enumNeeded, &enumNeeded, &enumCount, nullptr, nullptr) &&
            enumCount >= 8) {
            auto* arr = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
            bool sawSelf = false, sawNtfs = false;
            for (DWORD i = 0; i < enumCount; ++i) {
                if (arr[i].lpServiceName && std::wstring(arr[i].lpServiceName) == L"MicaRetailSvc70") sawSelf = true;
                if (arr[i].lpServiceName && std::wstring(arr[i].lpServiceName) == L"Ntfs") sawNtfs = true;
            }
            enumOk = sawSelf && sawNtfs;
        }
    }

    bool delOk = DeleteService(hSvc) != 0;
    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    if (!svcOk || !enumOk || !delOk) {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL SCM svc=" << svcOk << " enum=" << enumOk << " del=" << delOk << "\n";
        return 9;
    }

    // ------------------------------------------------------------------
    // 3. kernel32.dll: Win32 Console Buffer, Input Ring & Ctrl+C Handler
    // ------------------------------------------------------------------
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hIn  = GetStdHandle(STD_INPUT_HANDLE);
    if (GetFileType(hOut) != FILE_TYPE_CHAR) {
        HANDLE hConOut = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hConOut != INVALID_HANDLE_VALUE) hOut = hConOut;
    }
    if (GetFileType(hIn) != FILE_TYPE_CHAR) {
        HANDLE hConIn = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hConIn != INVALID_HANDLE_VALUE) hIn = hConIn;
    }
    DWORD mode = 0, mode2 = 0;
    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    wchar_t titleBuf[64]{};
    INPUT_RECORD irIn{}, irOut{};
    irIn.EventType = KEY_EVENT;
    irIn.Event.KeyEvent.bKeyDown = TRUE;
    irIn.Event.KeyEvent.wRepeatCount = 1;
    irIn.Event.KeyEvent.wVirtualKeyCode = 'M';
    irIn.Event.KeyEvent.uChar.UnicodeChar = L'M';
    DWORD nWr = 0, nRd = 0;

    bool conOk = GetConsoleMode(hOut, &mode) &&
                 SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) &&
                 GetConsoleMode(hOut, &mode2) && ((mode2 & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0) &&
                 SetConsoleTextAttribute(hOut, 0x0E) &&
                 GetConsoleScreenBufferInfo(hOut, &csbi) && csbi.dwSize.X == 120 && csbi.wAttributes == 0x0E &&
                 SetConsoleTitleW(L"MicaNT-M70-Retail") &&
                 GetConsoleTitleW(titleBuf, 64) > 0 && std::wstring(titleBuf) == L"MicaNT-M70-Retail" &&
                 WriteConsoleInputW(hIn, &irIn, 1, &nWr) && nWr == 1 &&
                 ReadConsoleInputW(hIn, &irOut, 1, &nRd) && nRd == 1 &&
                 irOut.EventType == KEY_EVENT && irOut.Event.KeyEvent.uChar.UnicodeChar == L'M' &&
                 SetConsoleCtrlHandler(RetailCtrlHandler, TRUE) &&
                 GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) &&
                 g_ctrlHits.load() == 1 && g_lastCtrlType.load() == CTRL_C_EVENT &&
                 SetConsoleCtrlHandler(RetailCtrlHandler, FALSE);
    if (!conOk) {
        std::cout << "[UNMOD_DIAG_CXX23] FAIL Console\n";
        return 10;
    }

    std::cout << "[UNMOD_DIAG_CXX23] PASS sym=OK walk=" << walkCnt
              << " mdmp=" << mdmpStreams
              << " svc=" << enumCount
              << " con=OK\n";
    return 0x70;
}
