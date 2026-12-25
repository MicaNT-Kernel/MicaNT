// ============================================================================
// MicaNT: Sovereign sfc_os.dll (181st Known System32 DLL — Milestone 117)
// Windows System File Protection Core (SfcIsFileProtected, SfcGetNextProtectedFile)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15A).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc42Xi1SfcCatOpMica(void* req, uint32_t sz);
__declspec(dllimport) void     __stdcall SetLastError(uint32_t err);
}

namespace {

struct ProtectedFileData {
    wchar_t  fileName[260];
    uint32_t fileNumber;
};

wchar_t toLowerW(wchar_t c) {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
}

bool containsSystem32(const wchar_t* path) {
    if (!path) return false;
    static constexpr wchar_t kSub[] = L"system32";
    for (size_t i = 0; path[i] != 0; ++i) {
        size_t j = 0;
        while (kSub[j] != 0 && path[i + j] != 0 && toLowerW(path[i + j]) == kSub[j]) ++j;
        if (kSub[j] == 0) return true;
    }
    return false;
}

void noteSfc(uint32_t code) {
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic = micant::abi::MICA_M117_MAGIC;
    req.op    = micant::abi::MICA_M117_OP_SFC_NOTE;
    req.arg0  = code;
    NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall SfcIsFileProtected(void* /*rpcHandle*/, const wchar_t* protFileName) {
    noteSfc(1u);
    if (!protFileName) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return containsSystem32(protFileName) ? 1 : 0;
}

__declspec(dllexport) int32_t __stdcall SfcGetNextProtectedFile(void* /*rpcHandle*/, ProtectedFileData* pData) {
    noteSfc(2u);
    if (!pData) { SetLastError(87u); return 0; }
    static const wchar_t* const kFiles[3] = {
        L"C:\\Windows\\System32\\ntoskrnl.exe",
        L"C:\\Windows\\System32\\ntdll.dll",
        L"C:\\Windows\\System32\\kernel32.dll"
    };
    if (pData->fileNumber >= 3u) {
        SetLastError(18u); // ERROR_NO_MORE_FILES
        return 0;
    }
    const wchar_t* src = kFiles[pData->fileNumber++];
    size_t i = 0;
    while (src[i] != 0 && i < 259u) { pData->fileName[i] = src[i]; ++i; }
    pData->fileName[i] = 0;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void __stdcall SfcWLEventLogon(void* /*pInfo*/)  { noteSfc(3u); }
__declspec(dllexport) void __stdcall SfcWLEventLogoff(void* /*pInfo*/) { noteSfc(4u); }

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
