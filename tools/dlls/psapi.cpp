/**
 * @file psapi.cpp
 * @brief Sovereign Process Status Helper API DLL (C:\Windows\System32\psapi.dll) for MicaNT.
 *
 * Milestone 69 — Clean-Room Windows NT x64 System Telemetry & Introspection Ecosystem.
 * Freestanding ISO C++23. ZERO direct `syscall` instructions!
 * Dynamically imports authentic PSAPI v2 (`K32*`) engines strictly from kernel32.dll
 * via real PE32+ IAT chaining:
 *   App -> psapi.dll (IAT) -> kernel32.dll (IAT) -> ntdll.dll -> Ring-0 ntoskrnl.exe!
 *
 * Exports authentic Win64 PSAPI APIs:
 *   EnumProcesses, EnumProcessModules, EnumProcessModulesEx,
 *   GetModuleBaseNameW/A, GetModuleFileNameExW/A, GetModuleInformation,
 *   GetProcessMemoryInfo, GetPerformanceInfo, EmptyWorkingSet,
 *   QueryWorkingSetEx, GetMappedFileNameW.
 */

#include <cstdint>
#include <cstddef>

extern "C" {

__declspec(dllimport) int32_t  K32EnumProcesses(uint32_t* lpidProcess, uint32_t cb, uint32_t* lpcbNeeded) noexcept;
__declspec(dllimport) int32_t  K32EnumProcessModules(void* hProcess, void** lphModule, uint32_t cb, uint32_t* lpcbNeeded) noexcept;
__declspec(dllimport) int32_t  K32EnumProcessModulesEx(void* hProcess, void** lphModule, uint32_t cb, uint32_t* lpcbNeeded, uint32_t dwFilterFlag) noexcept;
__declspec(dllimport) uint32_t K32GetModuleBaseNameW(void* hProcess, void* hModule, wchar_t* lpBaseName, uint32_t nSize) noexcept;
__declspec(dllimport) uint32_t K32GetModuleBaseNameA(void* hProcess, void* hModule, char* lpBaseName, uint32_t nSize) noexcept;
__declspec(dllimport) uint32_t K32GetModuleFileNameExW(void* hProcess, void* hModule, wchar_t* lpFilename, uint32_t nSize) noexcept;
__declspec(dllimport) uint32_t K32GetModuleFileNameExA(void* hProcess, void* hModule, char* lpFilename, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  K32GetModuleInformation(void* hProcess, void* hModule, void* lpmodinfo, uint32_t cb) noexcept;
__declspec(dllimport) int32_t  K32GetProcessMemoryInfo(void* hProcess, void* ppsmemCounters, uint32_t cb) noexcept;
__declspec(dllimport) int32_t  K32GetPerformanceInfo(void* pPerfInfo, uint32_t cb) noexcept;
__declspec(dllimport) int32_t  K32EmptyWorkingSet(void* hProcess) noexcept;
__declspec(dllimport) int32_t  K32QueryWorkingSetEx(void* hProcess, void* pv, uint32_t cb) noexcept;
__declspec(dllimport) uint32_t K32GetMappedFileNameW(void* hProcess, void* lpv, wchar_t* lpFilename, uint32_t nSize) noexcept;

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

__declspec(dllexport) int32_t EnumProcesses(uint32_t* lpidProcess, uint32_t cb, uint32_t* lpcbNeeded) noexcept {
    return K32EnumProcesses(lpidProcess, cb, lpcbNeeded);
}

__declspec(dllexport) int32_t EnumProcessModules(void* hProcess, void** lphModule, uint32_t cb, uint32_t* lpcbNeeded) noexcept {
    return K32EnumProcessModules(hProcess, lphModule, cb, lpcbNeeded);
}

__declspec(dllexport) int32_t EnumProcessModulesEx(
    void* hProcess, void** lphModule, uint32_t cb, uint32_t* lpcbNeeded, uint32_t dwFilterFlag
) noexcept {
    return K32EnumProcessModulesEx(hProcess, lphModule, cb, lpcbNeeded, dwFilterFlag);
}

__declspec(dllexport) uint32_t GetModuleBaseNameW(void* hProcess, void* hModule, wchar_t* lpBaseName, uint32_t nSize) noexcept {
    return K32GetModuleBaseNameW(hProcess, hModule, lpBaseName, nSize);
}

__declspec(dllexport) uint32_t GetModuleBaseNameA(void* hProcess, void* hModule, char* lpBaseName, uint32_t nSize) noexcept {
    return K32GetModuleBaseNameA(hProcess, hModule, lpBaseName, nSize);
}

__declspec(dllexport) uint32_t GetModuleFileNameExW(void* hProcess, void* hModule, wchar_t* lpFilename, uint32_t nSize) noexcept {
    return K32GetModuleFileNameExW(hProcess, hModule, lpFilename, nSize);
}

__declspec(dllexport) uint32_t GetModuleFileNameExA(void* hProcess, void* hModule, char* lpFilename, uint32_t nSize) noexcept {
    return K32GetModuleFileNameExA(hProcess, hModule, lpFilename, nSize);
}

__declspec(dllexport) int32_t GetModuleInformation(void* hProcess, void* hModule, void* lpmodinfo, uint32_t cb) noexcept {
    return K32GetModuleInformation(hProcess, hModule, lpmodinfo, cb);
}

__declspec(dllexport) int32_t GetProcessMemoryInfo(void* hProcess, void* ppsmemCounters, uint32_t cb) noexcept {
    return K32GetProcessMemoryInfo(hProcess, ppsmemCounters, cb);
}

__declspec(dllexport) int32_t GetPerformanceInfo(void* pPerfInfo, uint32_t cb) noexcept {
    return K32GetPerformanceInfo(pPerfInfo, cb);
}

__declspec(dllexport) int32_t EmptyWorkingSet(void* hProcess) noexcept {
    return K32EmptyWorkingSet(hProcess);
}

__declspec(dllexport) int32_t QueryWorkingSetEx(void* hProcess, void* pv, uint32_t cb) noexcept {
    return K32QueryWorkingSetEx(hProcess, pv, cb);
}

__declspec(dllexport) uint32_t GetMappedFileNameW(void* hProcess, void* lpv, wchar_t* lpFilename, uint32_t nSize) noexcept {
    return K32GetMappedFileNameW(hProcess, lpv, lpFilename, nSize);
}

} // extern "C"
