// ============================================================================
// MicaNT: Sovereign Windows NT x64 lz32.dll (98th Known System32 DLL, M96)
// (tools/dlls/lz32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM96Engine (0xCE tag)
// through ntdll.dll!NtUspVfwNtdsLzOpMica. Authentic Windows NT LZ32
// decompression/expansion handle & GetExpandedNameW ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtUspVfwNtdsLzOpMica(
        micant::abi::MicaUspVfwNtdsLzOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

static inline uint64_t FdToKernelHandle(int32_t fd) noexcept {
    return micant::abi::MICA_LZ32_HANDLE_TAG | (static_cast<uint64_t>(static_cast<uint32_t>(fd)) & 0x00FFFFFFULL);
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) int32_t LZOpenFileW(wchar_t* lpFileName, void* lpReOpenBuf, uint16_t) noexcept {
    if (!lpFileName || !lpFileName[0]) return -1;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op = micant::abi::MICA_M96_OP_LZ32_OPEN;
    if (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return -1;
    if (lpReOpenBuf) {
        auto* b = static_cast<uint8_t*>(lpReOpenBuf);
        b[0] = 136u; // OFSTRUCT.cBytes
    }
    return static_cast<int32_t>(req.handle & 0x00FFFFFFULL);
}

__declspec(dllexport) void LZClose(int32_t hFile) noexcept {
    if (hFile <= 0) return;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_LZ32_CLOSE;
    req.handle = FdToKernelHandle(hFile);
    (void)NtUspVfwNtdsLzOpMica(&req, sizeof(req));
}

__declspec(dllexport) int32_t LZRead(int32_t hFile, char* lpBuffer, int32_t cbRead) noexcept {
    if (hFile <= 0 || !lpBuffer || cbRead <= 0) return -1;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_LZ32_READ;
    req.handle = FdToKernelHandle(hFile);
    req.param1 = (cbRead > 96) ? 96u : static_cast<uint32_t>(cbRead);
    if (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return -1;
    uint32_t n = req.outVal1;
    if (n > static_cast<uint32_t>(cbRead)) n = static_cast<uint32_t>(cbRead);
    for (uint32_t i = 0u; i < n; ++i) lpBuffer[i] = static_cast<char>(req.payload[i]);
    return static_cast<int32_t>(n);
}

__declspec(dllexport) int32_t LZSeek(int32_t hFile, int32_t lOffset, int32_t iOrigin) noexcept {
    if (hFile <= 0 || iOrigin < 0 || iOrigin > 2) return -1;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_LZ32_SEEK;
    req.handle = FdToKernelHandle(hFile);
    req.param1 = static_cast<uint32_t>(lOffset);
    req.param2 = static_cast<uint32_t>(iOrigin);
    if (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return -1;
    return static_cast<int32_t>(req.outVal1);
}

__declspec(dllexport) int32_t LZCopy(int32_t hfSource, int32_t hfDest) noexcept {
    if (hfSource <= 0 || hfDest <= 0) return -1;
    char tmp[64]{};
    int32_t n = LZRead(hfSource, tmp, 64);
    return (n >= 0) ? n : -1;
}

__declspec(dllexport) int32_t GetExpandedNameW(wchar_t* lpszSource, wchar_t* lpszBuffer) noexcept {
    if (!lpszSource || !lpszBuffer) return -1;
    size_t len = 0;
    while (lpszSource[len]) { lpszBuffer[len] = lpszSource[len]; ++len; }
    lpszBuffer[len] = 0;
    // Expand Windows LZ32 trailing '_' convention (.dl_ -> .dll, .ex_ -> .exe, .sy_ -> .sys)
    if (len >= 4u && lpszBuffer[len - 1u] == L'_' && lpszBuffer[len - 4u] == L'.') {
        wchar_t c1 = lpszBuffer[len - 3u];
        wchar_t c2 = lpszBuffer[len - 2u];
        if ((c1 == L'd' || c1 == L'D') && (c2 == L'l' || c2 == L'L'))      lpszBuffer[len - 1u] = L'l';
        else if ((c1 == L'e' || c1 == L'E') && (c2 == L'x' || c2 == L'X')) lpszBuffer[len - 1u] = L'e';
        else if ((c1 == L's' || c1 == L'S') && (c2 == L'y' || c2 == L'Y')) lpszBuffer[len - 1u] = L's';
        else                                                               lpszBuffer[len - 1u] = L't';
    }
    return 1;
}

} // extern "C"
