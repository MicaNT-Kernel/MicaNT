// Unmodified Retail Standard-Toolchain Multi-Threaded C++23 System Introspection App (Milestone 69)
// Compiled with stock `clang++ -std=c++23 -O2 -static-libstdc++ -static-libgcc -Wl,-s -lpsapi -lversion -ladvapi32`
// ZERO MicaNT headers, ZERO freestanding flags, ZERO custom syscalls!

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <atomic>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

int main() {
    // 1. Hardware & Memory Telemetry
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    if (si.dwNumberOfProcessors != 4 || si.dwPageSize != 4096 || si.dwAllocationGranularity != 65536) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GetSystemInfo cpus=" << si.dwNumberOfProcessors << "\n";
        return 1;
    }

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (!GlobalMemoryStatusEx(&ms) || ms.ullTotalPhys == 0 || ms.ullAvailPhys == 0) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GlobalMemoryStatusEx\n";
        return 2;
    }

    // 2. Logical Processor & NUMA Topology (2-call pattern)
    DWORD lpiLen = 0;
    (void)GetLogicalProcessorInformation(nullptr, &lpiLen);
    if (lpiLen == 0 || (lpiLen % sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION)) != 0) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GetLogicalProcessorInformation size=" << lpiLen << "\n";
        return 3;
    }
    std::vector<SYSTEM_LOGICAL_PROCESSOR_INFORMATION> lpi(lpiLen / sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION));
    if (!GetLogicalProcessorInformation(lpi.data(), &lpiLen)) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GetLogicalProcessorInformation fill\n";
        return 4;
    }
    int cores = 0, numaNodes = 0, packages = 0;
    for (const auto& e : lpi) {
        if (e.Relationship == RelationProcessorCore) ++cores;
        else if (e.Relationship == RelationNumaNode) ++numaNodes;
        else if (e.Relationship == RelationProcessorPackage) ++packages;
    }
    if (cores != 4 || numaNodes != 2 || packages != 1) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL topology cores=" << cores
                  << " numa=" << numaNodes << " pkg=" << packages << "\n";
        return 5;
    }

    // 3. System Identity & Standard Directories
    wchar_t compName[64]{};
    DWORD compLen = 64;
    if (!GetComputerNameW(compName, &compLen) || std::wstring(compName) != L"MicaNT") {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GetComputerNameW\n";
        return 6;
    }
    wchar_t userName[64]{};
    DWORD userLen = 64;
    if (!GetUserNameW(userName, &userLen) || std::wstring(userName) != L"SYSTEM") {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GetUserNameW\n";
        return 7;
    }
    wchar_t sysDir[128]{}, winDir[128]{};
    if (GetSystemDirectoryW(sysDir, 128) == 0 || std::wstring(sysDir) != L"C:\\Windows\\System32" ||
        GetWindowsDirectoryW(winDir, 128) == 0 || std::wstring(winDir) != L"C:\\Windows") {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL Directories\n";
        return 8;
    }

    // 4. Live Multi-Threaded Toolhelp32 Snapshot (Process + Thread + Module)
    std::atomic<bool> workerReady{false};
    std::atomic<bool> workerStop{false};
    std::thread worker([&]() {
        workerReady.store(true, std::memory_order_release);
        while (!workerStop.load(std::memory_order_acquire)) {
            Sleep(1);
        }
    });
    while (!workerReady.load(std::memory_order_acquire)) std::this_thread::yield();

    const DWORD myPid = GetCurrentProcessId();
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD | TH32CS_SNAPMODULE, myPid);
    int procCount = 0, ownThreads = 0, modCount = 0;
    bool selfProcFound = false;

    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                ++procCount;
                if (pe.th32ProcessID == myPid) selfProcFound = true;
            } while (Process32NextW(hSnap, &pe));
        }

        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(hSnap, &te)) {
            do {
                if (te.th32OwnerProcessID == myPid) ++ownThreads;
            } while (Thread32Next(hSnap, &te));
        }

        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(hSnap, &me)) {
            do {
                if (me.modBaseAddr != nullptr && me.modBaseSize > 0) ++modCount;
            } while (Module32NextW(hSnap, &me));
        }
        CloseHandle(hSnap);
    }

    workerStop.store(true, std::memory_order_release);
    worker.join();

    if (!selfProcFound || procCount < 2 || ownThreads < 2 || modCount < 4) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL Toolhelp32 self=" << selfProcFound
                  << " procs=" << procCount << " thr=" << ownThreads << " mods=" << modCount << "\n";
        return 9;
    }

    // 5. PSAPI v2 Introspection (kernel32 K32* + dynamic psapi.dll load!)
    DWORD pids[32]{};
    DWORD pidsNeeded = 0;
    if (!EnumProcesses(pids, sizeof(pids), &pidsNeeded) || pidsNeeded < sizeof(DWORD) * 2) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL EnumProcesses\n";
        return 10;
    }
    HMODULE mods[32]{};
    DWORD modsNeeded = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &modsNeeded) || modsNeeded < sizeof(HMODULE) * 4) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL EnumProcessModules\n";
        return 11;
    }
    MODULEINFO mi{};
    wchar_t modBase[128]{}, modPath[260]{};
    if (!GetModuleInformation(GetCurrentProcess(), mods[0], &mi, sizeof(mi)) ||
        mi.lpBaseOfDll == nullptr || mi.SizeOfImage == 0 ||
        GetModuleBaseNameW(GetCurrentProcess(), mods[0], modBase, 128) == 0 ||
        GetModuleFileNameExW(GetCurrentProcess(), mods[0], modPath, 260) == 0) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GetModuleInformation/Name\n";
        return 12;
    }
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    PERFORMANCE_INFORMATION perf{};
    perf.cb = sizeof(perf);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc)) ||
        pmc.WorkingSetSize == 0 || pmc.PrivateUsage == 0 ||
        !GetPerformanceInfo(&perf, sizeof(perf)) || perf.PageSize != 4096 || perf.ProcessCount < 2) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL PSAPI Mem/Perf\n";
        return 13;
    }

    // Verify sovereign psapi.dll dynamic load & forwarding from retail C++23!
    HMODULE hPsapi = LoadLibraryW(L"psapi.dll");
    if (!hPsapi) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL LoadLibrary(psapi.dll)\n";
        return 14;
    }
    using GetPerfFn = BOOL(WINAPI*)(PPERFORMANCE_INFORMATION, DWORD);
    auto fnPerf = reinterpret_cast<GetPerfFn>(GetProcAddress(hPsapi, "GetPerformanceInfo"));
    PERFORMANCE_INFORMATION perf2{};
    perf2.cb = sizeof(perf2);
    bool psapiDynOk = (fnPerf != nullptr && fnPerf(&perf2, sizeof(perf2)) && perf2.PageSize == 4096);
    FreeLibrary(hPsapi);
    if (!psapiDynOk) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL psapi.dll GetPerformanceInfo\n";
        return 15;
    }

    // 6. Version Resource Introspection via version.dll
    const wchar_t* kKernelPath = L"C:\\Windows\\System32\\ntoskrnl.exe";
    DWORD verHandle = 0;
    DWORD verSz = GetFileVersionInfoSizeW(kKernelPath, &verHandle);
    if (verSz < sizeof(VS_FIXEDFILEINFO)) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GetFileVersionInfoSizeW=" << verSz << "\n";
        return 16;
    }
    std::vector<uint8_t> verBuf(verSz);
    if (!GetFileVersionInfoW(kKernelPath, 0, verSz, verBuf.data())) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL GetFileVersionInfoW\n";
        return 17;
    }
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT ffiLen = 0;
    if (!VerQueryValueW(verBuf.data(), L"\\", reinterpret_cast<void**>(&ffi), &ffiLen) ||
        !ffi || ffi->dwSignature != 0xFEEF04BDu) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL VerQueryValueW root\n";
        return 18;
    }
    uint32_t vMaj = HIWORD(ffi->dwFileVersionMS);
    uint32_t vMin = LOWORD(ffi->dwFileVersionMS);
    uint32_t vBld = HIWORD(ffi->dwFileVersionLS);
    uint32_t vRev = LOWORD(ffi->dwFileVersionLS);

    wchar_t* prodName = nullptr;
    UINT prodLen = 0;
    if (!VerQueryValueW(verBuf.data(), L"\\StringFileInfo\\040904B0\\ProductName",
                        reinterpret_cast<void**>(&prodName), &prodLen) ||
        !prodName || std::wstring(prodName) != L"MicaNT Operating System") {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL VerQueryValueW ProductName\n";
        return 19;
    }

    uint16_t* trans = nullptr;
    UINT transLen = 0;
    if (!VerQueryValueW(verBuf.data(), L"\\VarFileInfo\\Translation",
                        reinterpret_cast<void**>(&trans), &transLen) ||
        !trans || transLen < 4 || trans[0] != 0x0409u || trans[1] != 0x04B0u) {
        std::cout << "[UNMOD_SYSINFO_CXX23] FAIL VerQueryValueW Translation\n";
        return 20;
    }

    std::cout << "[UNMOD_SYSINFO_CXX23] PASS cpus=" << cores
              << " numa=" << numaNodes
              << " procs=" << procCount
              << " threads=" << ownThreads
              << " mods=" << modCount
              << " ver=" << vMaj << "." << vMin << "." << vBld << "." << vRev << "\n";
    return 0x69;
}
