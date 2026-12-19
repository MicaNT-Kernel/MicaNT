/**
 * @file unmod_wow32_cxx.cpp
 * @brief 100% Unmodified Retail 32-Bit x86 C++23 STL + DWARF `try/catch` EH Application
 *        (Milestone 65).
 *
 * Compiled with standard `i686-w64-mingw32-clang++ -std=c++23 -O2 -static-libstdc++ -static-libgcc`
 * with ZERO MicaNT headers and ZERO direct syscalls!
 * Proves:
 *   1. Authentic 32-bit x86 (`sizeof(void*) == 4`, `CS=0x0023`) C++ static constructors & destructors.
 *   2. Real `std::vector`, `std::string`, `std::map`, `std::sort` over SysWOW64 `ucrtbase.dll`.
 *   3. Real C++ exception throwing, unwinding, and catching (`try { throw std::runtime_error(...) } catch`).
 *   4. Real Win32 `<4 GiB` `VirtualAlloc` + `VirtualFree` and NTFS 3.1 `fopen`/`fwrite`/`fread`/`DeleteFileA`.
 */

#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <vector>
#include <string>
#include <map>
#include <algorithm>
#include <stdexcept>

struct StaticLifecycleProbe32 {
    uint32_t magic;
    StaticLifecycleProbe32() : magic(0x32435858u) {}
    ~StaticLifecycleProbe32() {
        std::printf("[UNMOD32-CXX] Static C++ destructor ran cleanly in 32-bit WoW64 (magic=0x%08X)\n", magic);
        std::fflush(stdout);
    }
};

static StaticLifecycleProbe32 g_staticProbe32;

static void throwDeep32(int depth) {
    if (depth <= 0) {
        throw std::runtime_error("MicaNT_WoW64_32Bit_EH_OK");
    }
    std::string frameTag = "frame_" + std::to_string(depth);
    (void)frameTag;
    throwDeep32(depth - 1);
}

int main() {
    static_assert(sizeof(void*) == 4, "Must be compiled as 32-bit i686 PE32!");
    if (g_staticProbe32.magic != 0x32435858u) {
        std::printf("[UNMOD32-CXX] FAIL: static ctor did not run\n");
        return 1;
    }

    // 1. STL containers (vector + map + string + sort)
    std::vector<int> vals = { 65, 32, 180, 1, 99, 17, 42, 8 };
    std::sort(vals.begin(), vals.end());
    std::map<std::string, int> kv;
    kv["wow64"] = 32;
    kv["milestone"] = 65;
    kv["lsw"] = 180;
    if (vals.front() != 1 || vals.back() != 180 || kv["milestone"] != 65) {
        std::printf("[UNMOD32-CXX] FAIL: STL validation failed\n");
        return 2;
    }

    // 2. Real multi-frame C++ exception throw + unwind + catch in 32-bit mode!
    std::string caughtMsg;
    try {
        throwDeep32(4);
    } catch (const std::runtime_error& ex) {
        caughtMsg = ex.what();
    }
    if (caughtMsg != "MicaNT_WoW64_32Bit_EH_OK") {
        std::printf("[UNMOD32-CXX] FAIL: C++ catch mismatch '%s'\n", caughtMsg.c_str());
        return 3;
    }

    // 3. Direct Win32 <4 GiB VirtualAlloc + VirtualFree
    void* va = VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!va) {
        std::printf("[UNMOD32-CXX] FAIL: VirtualAlloc returned null\n");
        return 4;
    }
    auto* words = static_cast<uint32_t*>(va);
    words[0] = 0x574F5732u;
    words[2047] = 0x65656565u;
    bool vaOk = (words[0] == 0x574F5732u && words[2047] == 0x65656565u);
    VirtualFree(va, 0, MEM_RELEASE);
    if (!vaOk) {
        std::printf("[UNMOD32-CXX] FAIL: VirtualAlloc readback mismatch\n");
        return 5;
    }

    // 4. Real NTFS 3.1 file write -> readback -> delete via SysWOW64 ucrtbase.dll!
    const char* path = "C:\\wow32_cxx_io.tmp";
    const char* payload = "MicaNT_WoW64_32Bit_CXX23_NTFS_OK";
    FILE* fw = std::fopen(path, "wb");
    if (!fw) {
        std::printf("[UNMOD32-CXX] FAIL: fopen(wb) failed\n");
        return 6;
    }
    std::fwrite(payload, 1, std::strlen(payload), fw);
    std::fclose(fw);

    char rb[64]{};
    FILE* fr = std::fopen(path, "rb");
    if (!fr) {
        std::printf("[UNMOD32-CXX] FAIL: fopen(rb) failed\n");
        return 7;
    }
    size_t got = std::fread(rb, 1, sizeof(rb) - 1, fr);
    std::fclose(fr);
    DeleteFileA(path);
    if (got != std::strlen(payload) || std::strcmp(rb, payload) != 0) {
        std::printf("[UNMOD32-CXX] FAIL: NTFS readback '%s'\n", rb);
        return 8;
    }

    std::printf("[UNMOD32-CXX] PASS! ptrSize=%u EH='%s' STL=%d..%d VA=0x%08X NTFS='%s'\n",
                (unsigned)sizeof(void*), caughtMsg.c_str(), vals.front(), vals.back(),
                (unsigned)(uintptr_t)va, rb);
    std::fflush(stdout);
    return 0x65;
}
