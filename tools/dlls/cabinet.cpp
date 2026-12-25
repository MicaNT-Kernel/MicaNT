/**
 * @file cabinet.cpp
 * @brief Sovereign Windows NT x64 Compression API DLL
 *        (C:\Windows\System32\cabinet.dll, 55th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <compressapi.h> APIs directly into Ring-0 BareMetalM86Engine (handle tag 0x8C, SSN 0x11C).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtCabMprXInputDsoundOpMica(micant::abi::MicaCabMprXInputDsoundOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

__declspec(dllexport) int32_t CreateCompressor(
    uint32_t algorithm,
    void* /*allocationRoutines*/,
    void** compressorHandle
) noexcept {
    if (!compressorHandle) { SetLastError(87u); return 0; }
    *compressorHandle = nullptr;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_CAB_CREATE_COMP;
    req.param1 = algorithm;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    *compressorHandle = reinterpret_cast<void*>(req.handle);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t Compress(
    void* compressorHandle,
    const void* uncompressedData,
    size_t uncompressedDataSize,
    void* compressedBuffer,
    size_t compressedBufferSize,
    size_t* compressedDataSize
) noexcept {
    if (!compressorHandle || !compressedDataSize || (uncompressedDataSize > 0u && !uncompressedData)) {
        SetLastError(87u);
        return 0;
    }
    if (uncompressedDataSize > 1024u) { SetLastError(87u); return 0; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op          = micant::abi::MICA_M86_OP_CAB_COMPRESS;
    req.handle      = reinterpret_cast<uint64_t>(compressorHandle);
    req.inBufVa     = reinterpret_cast<uint64_t>(uncompressedData);
    req.inBufBytes  = static_cast<uint32_t>(uncompressedDataSize);
    req.outBufVa    = reinterpret_cast<uint64_t>(compressedBuffer);
    req.outBufBytes = (compressedBufferSize > 1024u) ? 1024u : static_cast<uint32_t>(compressedBufferSize);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) {
        SetLastError(87u);
        return 0;
    }
    *compressedDataSize = static_cast<size_t>(req.outLen);
    if (req.status != 0u) {
        SetLastError(req.status);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CloseCompressor(void* compressorHandle) noexcept {
    if (!compressorHandle) { SetLastError(6u); return 0; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_CAB_CLOSE_COMP;
    req.handle = reinterpret_cast<uint64_t>(compressorHandle);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CreateDecompressor(
    uint32_t algorithm,
    void* /*allocationRoutines*/,
    void** decompressorHandle
) noexcept {
    if (!decompressorHandle) { SetLastError(87u); return 0; }
    *decompressorHandle = nullptr;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_CAB_CREATE_DECOMP;
    req.param1 = algorithm;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    *decompressorHandle = reinterpret_cast<void*>(req.handle);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t Decompress(
    void* decompressorHandle,
    const void* compressedData,
    size_t compressedDataSize,
    void* uncompressedBuffer,
    size_t uncompressedBufferSize,
    size_t* uncompressedDataSize
) noexcept {
    if (!decompressorHandle || !compressedData || compressedDataSize == 0u || !uncompressedDataSize) {
        SetLastError(87u);
        return 0;
    }
    if (compressedDataSize > 1024u) { SetLastError(87u); return 0; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op          = micant::abi::MICA_M86_OP_CAB_DECOMPRESS;
    req.handle      = reinterpret_cast<uint64_t>(decompressorHandle);
    req.inBufVa     = reinterpret_cast<uint64_t>(compressedData);
    req.inBufBytes  = static_cast<uint32_t>(compressedDataSize);
    req.outBufVa    = reinterpret_cast<uint64_t>(uncompressedBuffer);
    req.outBufBytes = (uncompressedBufferSize > 1024u) ? 1024u : static_cast<uint32_t>(uncompressedBufferSize);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) {
        SetLastError(87u);
        return 0;
    }
    *uncompressedDataSize = static_cast<size_t>(req.outLen);
    if (req.status != 0u) {
        SetLastError(req.status);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CloseDecompressor(void* decompressorHandle) noexcept {
    if (!decompressorHandle) { SetLastError(6u); return 0; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_CAB_CLOSE_DECOMP;
    req.handle = reinterpret_cast<uint64_t>(decompressorHandle);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryCompressorInformation(
    void* compressorHandle,
    uint32_t compressInformationClass,
    void* compressInformation,
    size_t compressInformationSize
) noexcept {
    if (!compressorHandle || !compressInformation || compressInformationSize < sizeof(uint32_t)) {
        SetLastError(87u);
        return 0;
    }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_CAB_QUERY_INFO;
    req.handle = reinterpret_cast<uint64_t>(compressorHandle);
    req.param1 = compressInformationClass;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    *static_cast<uint32_t*>(compressInformation) = req.param3;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ResetCompressor(void* compressorHandle) noexcept {
    if (!compressorHandle) { SetLastError(6u); return 0; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_CAB_RESET;
    req.handle = reinterpret_cast<uint64_t>(compressorHandle);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ResetDecompressor(void* decompressorHandle) noexcept {
    return ResetCompressor(decompressorHandle);
}

} // extern "C"
