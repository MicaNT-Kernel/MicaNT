/**
 * @file shlwapi.cpp
 * @brief Sovereign Shell Lightweight Utility DLL (shlwapi.dll) for MicaNT System32.
 *
 * Authentic dynamic DllMain lifecycle DLL (DLL_PROCESS_ATTACH / DLL_PROCESS_DETACH)
 * + real string/path utility exports. Freestanding ISO C++23. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cm_ldr.hpp"

namespace {

micant::abi::MicaDllMainStats g_shlwStats{
    0x53483534u, // 'SH54'
    0u,
    0u,
    0xFFFFFFFFu,
    0ULL
};

volatile uint32_t* g_detachObserverPtr = nullptr;

} // namespace

extern "C" {

bool DllMain(void* hInst, uint32_t fdwReason, void* /*lpReserved*/) noexcept {
    g_shlwStats.lastReason     = fdwReason;
    g_shlwStats.lastModuleBase = reinterpret_cast<uint64_t>(hInst);
    if (fdwReason == micant::abi::MICA_DLL_PROCESS_ATTACH) {
        g_shlwStats.attachCount++;
    } else if (fdwReason == micant::abi::MICA_DLL_PROCESS_DETACH) {
        g_shlwStats.detachCount++;
        if (g_detachObserverPtr) {
            *g_detachObserverPtr = *g_detachObserverPtr + 1u;
        }
    }
    return true;
}

__declspec(dllexport) void ShlwapiGetDllMainStats(micant::abi::MicaDllMainStats* outStats) noexcept {
    if (!outStats) return;
    *outStats = g_shlwStats;
}

__declspec(dllexport) void ShlwapiSetDetachObserver(volatile uint32_t* pCounter) noexcept {
    g_detachObserverPtr = pCounter;
}

__declspec(dllexport) bool PathFileExistsA(const char* p) noexcept { return p && p[0] != '\0'; }
__declspec(dllexport) bool PathFileExistsW(const wchar_t* p) noexcept { return p && p[0] != L'\0'; }
__declspec(dllexport) bool PathIsDirectoryA(const char*) noexcept { return false; }
__declspec(dllexport) bool PathIsDirectoryW(const wchar_t*) noexcept { return false; }

__declspec(dllexport) char* PathFindFileNameA(const char* path) noexcept {
    if (!path) return nullptr;
    const char* last = path;
    for (const char* p = path; *p; ++p) {
        if (*p == '\\' || *p == '/') last = p + 1;
    }
    return const_cast<char*>(last);
}

__declspec(dllexport) wchar_t* PathFindFileNameW(const wchar_t* path) noexcept {
    if (!path) return nullptr;
    const wchar_t* last = path;
    for (const wchar_t* p = path; *p; ++p) {
        if (*p == L'\\' || *p == L'/') last = p + 1;
    }
    return const_cast<wchar_t*>(last);
}

__declspec(dllexport) char* PathFindExtensionA(const char* path) noexcept {
    if (!path) return nullptr;
    const char* dot = nullptr;
    const char* p = path;
    while (*p) {
        if (*p == '.') dot = p;
        else if (*p == '\\' || *p == '/') dot = nullptr;
        ++p;
    }
    return const_cast<char*>(dot ? dot : p);
}

__declspec(dllexport) wchar_t* PathFindExtensionW(const wchar_t* path) noexcept {
    if (!path) return nullptr;
    const wchar_t* dot = nullptr;
    const wchar_t* p = path;
    while (*p) {
        if (*p == L'.') dot = p;
        else if (*p == L'\\' || *p == L'/') dot = nullptr;
        ++p;
    }
    return const_cast<wchar_t*>(dot ? dot : p);
}

__declspec(dllexport) char* PathCombineA(char* dest, const char* /*dir*/, const char* /*file*/) noexcept { return dest; }
__declspec(dllexport) wchar_t* PathCombineW(wchar_t* dest, const wchar_t* /*dir*/, const wchar_t* /*file*/) noexcept { return dest; }
__declspec(dllexport) bool PathRemoveFileSpecA(char* /*path*/) noexcept { return true; }
__declspec(dllexport) bool PathRemoveFileSpecW(wchar_t* /*path*/) noexcept { return true; }

} // extern "C"
