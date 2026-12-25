// ============================================================================
// MicaNT: Sovereign dsuiext.dll (188th Known System32 DLL — Milestone 119)
// Directory Services UI Extensions (0xFF2B Ring-0 Icon/Browse Handle)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15E).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc40DsuiRichBcpOpMica(void* req, uint32_t sz);
}

namespace {

void noteDsui(uint32_t code) {
    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    req.magic = micant::abi::MICA_M119_MAGIC;
    req.op    = micant::abi::MICA_M119_OP_DSUI_NOTE;
    req.arg0  = code;
    NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall DsBrowseForContainerW(void* pInfo) {
    noteDsui(1u);
    if (!pInfo) return -1;
    return 1; // IDOK
}

__declspec(dllexport) int32_t __stdcall DsBrowseForContainerA(void* pInfo) {
    noteDsui(2u);
    if (!pInfo) return -1;
    return 1; // IDOK
}

__declspec(dllexport) void* __stdcall DsGetIcon(uint32_t dwFlags, const uint16_t* /*pszObjectClass*/, int32_t cxImage, int32_t /*cyImage*/) {
    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    req.magic = micant::abi::MICA_M119_MAGIC;
    req.op    = micant::abi::MICA_M119_OP_DSUI_OPEN;
    req.flags = dwFlags;
    req.arg0  = static_cast<uint32_t>(cxImage);
    req.val64 = 0x44535549ULL; // 'DSUI'
    if (NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) return nullptr;
    return reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
}

__declspec(dllexport) int32_t __stdcall DsGetFriendlyClassName(const uint16_t* /*pszObjectClass*/, uint16_t* pszBuffer, uint32_t cchBuffer) {
    noteDsui(3u);
    if (!pszBuffer || cchBuffer < 5u) return static_cast<int32_t>(0x80070057u);
    pszBuffer[0] = 'U'; pszBuffer[1] = 's'; pszBuffer[2] = 'e'; pszBuffer[3] = 'r'; pszBuffer[4] = 0u;
    return 0;
}

__declspec(dllexport) int32_t __stdcall DllCanUnloadNow() { return 0; }
__declspec(dllexport) int32_t __stdcall DllGetClassObject(const void*, const void*, void** ppv) {
    if (ppv) *ppv = nullptr;
    return static_cast<int32_t>(0x80040111u);
}
__declspec(dllexport) int32_t __stdcall DllRegisterServer() { return 0; }
__declspec(dllexport) int32_t __stdcall DllUnregisterServer() { return 0; }

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
