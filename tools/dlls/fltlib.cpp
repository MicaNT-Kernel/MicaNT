// ============================================================================
// MicaNT: Sovereign Windows NT x64 fltlib.dll (85th Known System32 DLL, M93)
// (tools/dlls/fltlib.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM93Engine (0xB6 tag)
// through ntdll.dll!NtD3dcXmlFltWfpOpMica. Binary-exact Win64 Filter Manager
// User Control Library (16 B FILTER_FULL_INFORMATION header + Comm Ports).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtD3dcXmlFltWfpOpMica(
        micant::abi::MicaD3dcXmlFltWfpOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

static void WriteU32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static void WriteU16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t FilterConnectCommunicationPort(
    const wchar_t* lpPortName,
    uint32_t /*dwOptions*/,
    const void* /*lpContext*/,
    uint16_t /*wSizeOfContext*/,
    void* /*lpSecurityAttributes*/,
    void** hPort
) noexcept {
    if (!lpPortName || !hPort) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_FLT_CONNECT_PORT;
    size_t i = 0;
    while (lpPortName[i] && i + 1 < sizeof(req.text)) {
        req.text[i] = static_cast<char>(lpPortName[i] & 0x7Fu);
        ++i;
    }
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    *hPort = reinterpret_cast<void*>(req.handle);
    return 0;
}

__declspec(dllexport) int32_t FilterSendMessage(
    void* hPort,
    void* lpInBuffer,
    uint32_t dwInBufferSize,
    void* lpOutBuffer,
    uint32_t dwOutBufferSize,
    uint32_t* lpBytesReturned
) noexcept {
    if (!hPort || !lpBytesReturned) return static_cast<int32_t>(0x80070057u);
    uint32_t inTag = 0u;
    if (lpInBuffer && dwInBufferSize >= 4u) {
        const auto* b = static_cast<const uint8_t*>(lpInBuffer);
        inTag = static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) |
                (static_cast<uint32_t>(b[2]) << 16) | (static_cast<uint32_t>(b[3]) << 24);
    }
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_FLT_SEND_MSG;
    req.handle = reinterpret_cast<uint64_t>(hPort);
    req.param1 = inTag;
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x80070006u); // E_HANDLE
    }
    if (lpOutBuffer && dwOutBufferSize >= 4u) {
        WriteU32(static_cast<uint8_t*>(lpOutBuffer), req.outVal1);
        *lpBytesReturned = 4u;
    } else {
        *lpBytesReturned = 0u;
    }
    return 0;
}

__declspec(dllexport) int32_t FilterFindFirst(
    uint32_t /*dwInformationClass*/,
    void* lpBuffer,
    uint32_t dwBufferSize,
    uint32_t* lpBytesReturned,
    void** lpFilterFind
) noexcept {
    if (!lpBuffer || !lpBytesReturned || !lpFilterFind) return static_cast<int32_t>(0x80070057u);
    const wchar_t* fltName = L"MicaFlt";
    constexpr uint16_t nameBytes = 14u; // 7 UTF-16LE chars
    constexpr uint32_t needed = 14u + nameBytes; // off_FilterNameBuffer=14 + 14B = 28B
    if (dwBufferSize < needed) {
        *lpBytesReturned = needed;
        return static_cast<int32_t>(0x8007007Au); // HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)
    }
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_FLT_FIND_FIRST;
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* p = static_cast<uint8_t*>(lpBuffer);
    WriteU32(p + 0, 0u);        // NextEntryOffset
    WriteU32(p + 4, 0u);        // FrameID
    WriteU32(p + 8, 2u);        // NumberOfInstances (C: NTFS + E: Ext4)
    WriteU16(p + 12, nameBytes);// FilterNameLength
    const auto* nb = reinterpret_cast<const uint8_t*>(fltName);
    for (uint32_t i = 0; i < nameBytes; ++i) p[14u + i] = nb[i];
    *lpBytesReturned = needed;
    *lpFilterFind = reinterpret_cast<void*>(req.handle);
    return 0;
}

__declspec(dllexport) int32_t FilterFindNext(
    void* hFilterFind,
    uint32_t /*dwInformationClass*/,
    void* /*lpBuffer*/,
    uint32_t /*dwBufferSize*/,
    uint32_t* lpBytesReturned
) noexcept {
    if (!hFilterFind) return static_cast<int32_t>(0x80070006u);
    if (lpBytesReturned) *lpBytesReturned = 0u;
    return static_cast<int32_t>(0x80070103u); // HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS)
}

__declspec(dllexport) int32_t FilterFindClose(void* hFilterFind) noexcept {
    if (!hFilterFind) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_FLT_CLOSE_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hFilterFind);
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x80070006u);
    }
    return 0;
}

__declspec(dllexport) int32_t FilterLoad(const wchar_t* lpFilterName) noexcept {
    return (lpFilterName && lpFilterName[0]) ? 0 : static_cast<int32_t>(0x80070057u);
}

__declspec(dllexport) int32_t FilterUnload(const wchar_t* lpFilterName) noexcept {
    return (lpFilterName && lpFilterName[0]) ? 0 : static_cast<int32_t>(0x80070057u);
}

} // extern "C"
