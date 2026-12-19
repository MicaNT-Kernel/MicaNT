/**
 * @file vcruntime140.cpp
 * @brief Sovereign Clean-Room Visual C++ Runtime DLL (vcruntime140.dll) for MicaNT System32 (Milestone 64).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: imports strictly from kernel32.dll & ntdll.dll IAT!
 *
 * Exports authentic MSVC / Win64 VC Runtime entry points:
 *   - __C_specific_handler (tail-forwarded to ntdll.dll!MicaNtCSpecificHandler)
 *   - memcpy / memmove / memset / memcmp / memchr / strchr / strrchr / strstr / wcschr / wcsrchr / wcsstr
 *   - __std_type_info_compare / __std_type_info_destroy_list / __std_type_info_name / __std_type_info_hash
 *   - __current_exception / __current_exception_context / __uncaught_exceptions / __processing_throw
 *   - __telemetry_main_invoke_trigger / __telemetry_main_return_trigger / _purecall
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/seh.hpp"

extern "C" {

__declspec(dllimport) uint32_t MicaNtCSpecificHandler(
    micant::abi::MicaExceptionRecord* excRec,
    void* establisherFrame,
    micant::abi::MicaContext64* ctx,
    micant::abi::MicaDispatcherContext* dispCtx
) noexcept;
__declspec(dllimport) void ExitProcess(uint32_t uExitCode) noexcept;

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

__declspec(dllexport) uint32_t __C_specific_handler(
    micant::abi::MicaExceptionRecord* excRec,
    void* establisherFrame,
    micant::abi::MicaContext64* ctx,
    micant::abi::MicaDispatcherContext* dispCtx
) noexcept {
    return MicaNtCSpecificHandler(excRec, establisherFrame, ctx, dispCtx);
}

__declspec(dllexport) void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

__declspec(dllexport) void* memmove(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    if (d == s || n == 0u) return dst;
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else {
        for (size_t i = n; i > 0; --i) d[i - 1u] = s[i - 1u];
    }
    return dst;
}

__declspec(dllexport) void* memset(void* dst, int c, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    unsigned char v = static_cast<unsigned char>(c);
    for (size_t i = 0; i < n; ++i) d[i] = v;
    return dst;
}

__declspec(dllexport) int memcmp(const void* a, const void* b, size_t n) noexcept {
    const auto* p = static_cast<const unsigned char*>(a);
    const auto* q = static_cast<const unsigned char*>(b);
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != q[i]) return static_cast<int>(p[i]) - static_cast<int>(q[i]);
    }
    return 0;
}

__declspec(dllexport) const void* memchr(const void* s, int c, size_t n) noexcept {
    const auto* p = static_cast<const unsigned char*>(s);
    unsigned char target = static_cast<unsigned char>(c);
    for (size_t i = 0; i < n; ++i) {
        if (p[i] == target) return &p[i];
    }
    return nullptr;
}

__declspec(dllexport) const char* strchr(const char* s, int c) noexcept {
    if (!s) return nullptr;
    char ch = static_cast<char>(c);
    while (*s) {
        if (*s == ch) return s;
        ++s;
    }
    return (ch == '\0') ? s : nullptr;
}

__declspec(dllexport) const char* strrchr(const char* s, int c) noexcept {
    if (!s) return nullptr;
    char ch = static_cast<char>(c);
    const char* last = nullptr;
    while (*s) {
        if (*s == ch) last = s;
        ++s;
    }
    return (ch == '\0') ? s : last;
}

__declspec(dllexport) const char* strstr(const char* haystack, const char* needle) noexcept {
    if (!haystack || !needle) return nullptr;
    if (*needle == '\0') return haystack;
    for (const char* p = haystack; *p != '\0'; ++p) {
        size_t k = 0;
        while (needle[k] && p[k] == needle[k]) ++k;
        if (needle[k] == '\0') return p;
    }
    return nullptr;
}

__declspec(dllexport) const wchar_t* wcschr(const wchar_t* s, wchar_t c) noexcept {
    if (!s) return nullptr;
    while (*s) {
        if (*s == c) return s;
        ++s;
    }
    return (c == L'\0') ? s : nullptr;
}

__declspec(dllexport) const wchar_t* wcsrchr(const wchar_t* s, wchar_t c) noexcept {
    if (!s) return nullptr;
    const wchar_t* last = nullptr;
    while (*s) {
        if (*s == c) last = s;
        ++s;
    }
    return (c == L'\0') ? s : last;
}

__declspec(dllexport) const wchar_t* wcsstr(const wchar_t* haystack, const wchar_t* needle) noexcept {
    if (!haystack || !needle) return nullptr;
    if (*needle == L'\0') return haystack;
    for (const wchar_t* p = haystack; *p != L'\0'; ++p) {
        size_t k = 0;
        while (needle[k] && p[k] == needle[k]) ++k;
        if (needle[k] == L'\0') return p;
    }
    return nullptr;
}

struct MicaStdTypeInfoData {
    const char* undecoratedName;
    char        decoratedName[1];
};

__declspec(dllexport) int __std_type_info_compare(
    const MicaStdTypeInfoData* lhs,
    const MicaStdTypeInfoData* rhs
) noexcept {
    if (lhs == rhs) return 0;
    if (!lhs) return -1;
    if (!rhs) return 1;
    const char* a = lhs->decoratedName;
    const char* b = rhs->decoratedName;
    if (a[0] != '\0') ++a;
    if (b[0] != '\0') ++b;
    while (*a && *a == *b) { ++a; ++b; }
    return static_cast<int>(static_cast<unsigned char>(*a)) -
           static_cast<int>(static_cast<unsigned char>(*b));
}

__declspec(dllexport) size_t __std_type_info_hash(const MicaStdTypeInfoData* data) noexcept {
    if (!data) return 0u;
    size_t h = 14695981039346656037ULL;
    const char* s = data->decoratedName;
    if (s[0] != '\0') ++s;
    while (*s) {
        h ^= static_cast<unsigned char>(*s++);
        h *= 1099511628211ULL;
    }
    return h;
}

__declspec(dllexport) const char* __std_type_info_name(
    MicaStdTypeInfoData* data,
    void* /*rootNode*/
) noexcept {
    if (!data) return "";
    return data->undecoratedName ? data->undecoratedName : data->decoratedName;
}

__declspec(dllexport) void __std_type_info_destroy_list(void* /*rootNode*/) noexcept {}

static void* s_curExc = nullptr;
static void* s_curExcCtx = nullptr;
static int   s_uncaughtCount = 0;

__declspec(dllexport) void** __current_exception() noexcept { return &s_curExc; }
__declspec(dllexport) void** __current_exception_context() noexcept { return &s_curExcCtx; }
__declspec(dllexport) int*   __processing_throw() noexcept { return &s_uncaughtCount; }
__declspec(dllexport) int    __uncaught_exceptions() noexcept { return s_uncaughtCount; }
__declspec(dllexport) void   __telemetry_main_invoke_trigger(const void*) noexcept {}
__declspec(dllexport) void   __telemetry_main_return_trigger(const void*) noexcept {}

__declspec(dllexport) int _purecall() noexcept {
    ExitProcess(0xC0000409u);
    return 0;
}

} // extern "C"
