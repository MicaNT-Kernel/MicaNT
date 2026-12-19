/**
 * @file unmod_cxx23_app.cpp
 * @brief 100% Unmodified Standard Windows x64 C++23 STL + Exception-Handling Application.
 *
 * Compiled with the standard UCRT toolchain (`clang++ -std=c++23 -O2 -static-libstdc++ -static-libgcc`)
 * with ZERO MicaNT headers, ZERO -ffreestanding, and ZERO -nostdlib.
 * Exercises genuine mainCRTStartup, API-Set Schema v6 (api-ms-win-crt-*), static C++ constructors/
 * destructors (_initterm / _crt_atexit), std::vector / std::string / std::sort / std::sqrt,
 * live C++23 `try { throw std::runtime_error(...); } catch (...)` unwinding over binary-exact
 * 1,232-byte Win64 CONTEXT + .pdata + RtlUnwindEx, standard C FILE* NTFS I/O, and Win32 APIs.
 */

#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <vector>
#include <string>
#include <algorithm>
#include <stdexcept>

struct GlobalCtorGuard {
    unsigned int magic;
    GlobalCtorGuard() : magic(0xC0FFEE64u) {}
    ~GlobalCtorGuard() {
        std::printf("[dtor] GlobalCtorGuard OK\n");
        std::fflush(stdout);
    }
};

static GlobalCtorGuard g_ctorGuard;

static void throwDeepHelper(int depth) {
    if (depth > 0) {
        std::string frameTag = "frame_cleanup_guard";
        throwDeepHelper(depth - 1);
        (void)frameTag.size();
    }
    throw std::runtime_error("MicaNT_Live_Cxx23_EH_OK");
}

int main(int argc, char** argv) {
    // 1. Verify C++ static global constructor ran via _initterm
    if (g_ctorGuard.magic != 0xC0FFEE64u) {
        std::printf("[FAIL] Static C++ constructor did not run\n");
        return 1;
    }

    // 2. Verify real argc/argv & environment variable OS=MicaNT
    bool hasVerifyFlag = false;
    for (int i = 0; i < argc; ++i) {
        if (argv[i] && std::strcmp(argv[i], "--verify-m64") == 0) {
            hasVerifyFlag = true;
        }
    }
    const char* osEnv = std::getenv("OS");
    bool envOk = (osEnv != nullptr && std::strcmp(osEnv, "MicaNT") == 0);

    // 3. Exercise real C++23 STL containers, dynamic heap, sorting, and floating-point math
    std::vector<int> nums = { 42, 7, 99, 1, 64, 13 };
    std::sort(nums.begin(), nums.end());
    std::string banner = "Unmodified C++23 STL";
    banner += " on MicaNT!";
    double rootVal = std::sqrt(4096.0);

    // 4. Exercise REAL C++23 try/catch exception unwinding across multiple stack frames + RAII cleanup!
    bool ehCaught = false;
    std::string caughtMsg;
    try {
        throwDeepHelper(2);
    } catch (const std::exception& e) {
        ehCaught = true;
        caughtMsg = e.what();
    }

    // 5. Exercise standard C FILE* stdio write/readback on live NTFS 3.1 + Win32 CRITICAL_SECTION & QPC
    const char* testPath = "C:\\Windows\\Minidump\\m64_cxx_io.txt";
    bool ioOk = false;
    if (FILE* fw = std::fopen(testPath, "wb")) {
        const char* payload = "MicaNT_UCRT_NTFS_FILE_OK";
        std::fwrite(payload, 1, std::strlen(payload), fw);
        std::fclose(fw);
        if (FILE* fr = std::fopen(testPath, "rb")) {
            char rbuf[64]{};
            size_t got = std::fread(rbuf, 1, sizeof(rbuf) - 1, fr);
            std::fclose(fr);
            rbuf[got] = '\0';
            ioOk = (std::strcmp(rbuf, payload) == 0);
        }
        DeleteFileA(testPath);
    }

    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    LARGE_INTEGER qpc{};
    BOOL qpcOk = QueryPerformanceCounter(&qpc);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);

    std::printf("%s | argc=%d flag=%d OS=%s | sorted=[%d,%d,%d,%d,%d,%d] | sqrt(4096)=%.1f | IO=%d QPC=%d\n",
                banner.c_str(), argc, hasVerifyFlag ? 1 : 0, osEnv ? osEnv : "?",
                nums[0], nums[1], nums[2], nums[3], nums[4], nums[5],
                rootVal, ioOk ? 1 : 0, (qpcOk && qpc.QuadPart > 0) ? 1 : 0);
    std::printf("Caught C++ exception: %s\n", ehCaught ? caughtMsg.c_str() : "NONE");
    std::fflush(stdout);

    bool allOk = hasVerifyFlag && envOk &&
                 (nums[0] == 1 && nums[5] == 99) &&
                 (rootVal > 63.9 && rootVal < 64.1) &&
                 ehCaught && (caughtMsg == "MicaNT_Live_Cxx23_EH_OK") &&
                 ioOk && (qpcOk != 0 && qpc.QuadPart > 0);
    return allOk ? 0x64 : 2;
}
