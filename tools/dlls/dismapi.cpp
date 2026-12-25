// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\dismapi.dll (#210 LANDMARK Known DLL!)
// Deployment Image Servicing and Management (DISM) API
// Disjoint Extended 16-Bit Handle Tag: 0xFF3C0000ULL (MICA_DISM_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx940_whve_drm_dism124.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx940WhveDrmDismOpMica(micant::abi::MicaDx940WhveDrmDismOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

static volatile uint32_t g_dismInitCount = 0u;

struct MicaDismPackage {
    const uint16_t* packageName;
    uint32_t        packageState; // 4 = Installed
    uint32_t        releaseType;  // 1 = Foundation
    uint16_t        installTime[8];
};

static void noteDism(uint32_t arg0) noexcept {
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic = micant::abi::MICA_M124_MAGIC;
    req.op    = micant::abi::MICA_M124_OP_DISM_NOTE;
    req.arg0  = arg0;
    (void)NtDx940WhveDrmDismOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t DismInitialize(
    uint32_t logLevel, const uint16_t* /*logFilePath*/, const uint16_t* /*scratchDirectory*/
) noexcept {
    __atomic_add_fetch(&g_dismInitCount, 1u, __ATOMIC_RELAXED);
    noteDism(0x10u | (logLevel & 0xFu));
    return 0;
}

__declspec(dllexport) int32_t DismOpenSession(
    const uint16_t* imagePath, const uint16_t* /*windowsDir*/,
    const uint16_t* /*systemDrive*/, uint32_t* session
) noexcept {
    if (!imagePath || !session) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic = micant::abi::MICA_M124_MAGIC;
    req.op    = micant::abi::MICA_M124_OP_DISM_OPEN;
    req.val64 = 0xD1500210ULL;
    uint64_t st = NtDx940WhveDrmDismOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);
    *session = static_cast<uint32_t>(req.handle); // 0xFF3C0001u fits cleanly in 32-bit DismSession!
    return 0;
}

__declspec(dllexport) int32_t DismCloseSession(uint32_t session) noexcept {
    if (session == 0u) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic  = micant::abi::MICA_M124_MAGIC;
    req.op     = micant::abi::MICA_M124_OP_DISM_CLOSE;
    req.handle = static_cast<uint64_t>(session);
    return (NtDx940WhveDrmDismOpMica(&req, sizeof(req)) == 0ULL) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t DismShutdown() noexcept {
    if (__atomic_load_n(&g_dismInitCount, __ATOMIC_RELAXED) > 0u) {
        __atomic_sub_fetch(&g_dismInitCount, 1u, __ATOMIC_RELAXED);
    }
    noteDism(0x20u);
    return 0;
}

__declspec(dllexport) int32_t DismGetPackages(uint32_t session, void** package, uint32_t* count) noexcept {
    if (session == 0u || !package || !count) return static_cast<int32_t>(0x80070057u);
    noteDism(0x30u);
    auto* pkg = static_cast<MicaDismPackage*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(MicaDismPackage)));
    if (!pkg) return static_cast<int32_t>(0x8007000Eu);
    static const uint16_t kPkg[] = { 'M','i','c','a','N','T','-','F','o','u','n','d','a','t','i','o','n','~','2','1','0',0 };
    pkg->packageName  = kPkg;
    pkg->packageState = 4u;
    pkg->releaseType  = 1u;
    *package = pkg;
    *count   = 1u;
    return 0;
}

__declspec(dllexport) int32_t DismDelete(void* dismStructure) noexcept {
    if (!dismStructure) return static_cast<int32_t>(0x80070057u);
    noteDism(0x40u);
    HeapFree(GetProcessHeap(), 0u, dismStructure);
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
