// ============================================================================
// MicaNT: Sovereign Windows NT x64 winusb.dll — LANDMARK 90th Known System32 DLL! (M94)
// (tools/dlls/winusb.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM94Engine (0xC2 tag)
// through ntdll.dll!NtXa2LdapOdbcWusbOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xa2_ldap_odbc_wusb94.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtXa2LdapOdbcWusbOpMica(
        micant::abi::MicaXa2LdapOdbcWusbOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

#pragma pack(push, 1)
struct UsbInterfaceDescriptor {
    uint8_t bLength;
    uint8_t bDescriptorType;
    uint8_t bInterfaceNumber;
    uint8_t bAlternateSetting;
    uint8_t bNumEndpoints;
    uint8_t bInterfaceClass;
    uint8_t bInterfaceSubClass;
    uint8_t bInterfaceProtocol;
    uint8_t iInterface;
};
static_assert(sizeof(UsbInterfaceDescriptor) == 9u);

struct WinUsbSetupPacket {
    uint8_t  requestType;
    uint8_t  request;
    uint16_t value;
    uint16_t index;
    uint16_t length;
};
static_assert(sizeof(WinUsbSetupPacket) == 8u);
#pragma pack(pop)

struct WinUsbPipeInfo {
    uint32_t pipeType; // 2 = UsbdPipeTypeBulk
    uint8_t  pipeId;
    uint8_t  pad0;
    uint16_t maximumPacketSize;
    uint8_t  interval;
    uint8_t  pad1[3];
};
static_assert(sizeof(WinUsbPipeInfo) == 12u);

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) int32_t WinUsb_Initialize(void* devHandle, void** ifaceHandle) noexcept {
    if (!devHandle || !ifaceHandle) return 0;
    *ifaceHandle = nullptr;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op = micant::abi::MICA_M94_OP_WINUSB_INIT;
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0;
    *ifaceHandle = reinterpret_cast<void*>(req.handle);
    return 1;
}

__declspec(dllexport) int32_t WinUsb_Free(void* ifaceHandle) noexcept {
    if (!ifaceHandle) return 0;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_WINUSB_FREE;
    req.handle = reinterpret_cast<uint64_t>(ifaceHandle);
    return (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t WinUsb_QueryInterfaceSettings(
    void* ifaceHandle, uint8_t altSetting, UsbInterfaceDescriptor* desc
) noexcept {
    if (!ifaceHandle || !desc || altSetting != 0u) return 0;
    desc->bLength            = 9u;
    desc->bDescriptorType    = 4u; // USB_INTERFACE_DESCRIPTOR_TYPE
    desc->bInterfaceNumber   = 0u;
    desc->bAlternateSetting  = 0u;
    desc->bNumEndpoints      = 2u; // Bulk IN 0x81 + Bulk OUT 0x02
    desc->bInterfaceClass    = 0xFFu;
    desc->bInterfaceSubClass = 0x00u;
    desc->bInterfaceProtocol = 0x00u;
    desc->iInterface         = 0u;
    return 1;
}

__declspec(dllexport) int32_t WinUsb_QueryPipe(
    void* ifaceHandle, uint8_t altSetting, uint8_t pipeIndex, WinUsbPipeInfo* pipeInfo
) noexcept {
    if (!ifaceHandle || !pipeInfo || altSetting != 0u || pipeIndex >= 2u) return 0;
    pipeInfo->pipeType          = 2u; // UsbdPipeTypeBulk
    pipeInfo->pipeId            = (pipeIndex == 0u) ? 0x81u : 0x02u;
    pipeInfo->pad0              = 0u;
    pipeInfo->maximumPacketSize = 512u;
    pipeInfo->interval          = 0u;
    pipeInfo->pad1[0] = pipeInfo->pad1[1] = pipeInfo->pad1[2] = 0u;
    return 1;
}

__declspec(dllexport) int32_t WinUsb_ControlTransfer(
    void* ifaceHandle, WinUsbSetupPacket setupPkt, uint8_t* buffer, uint32_t bufferLen,
    uint32_t* lengthTransferred, void*
) noexcept {
    if (!ifaceHandle) return 0;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_WINUSB_CTRL_XFER;
    req.handle = reinterpret_cast<uint64_t>(ifaceHandle);
    req.param1 = (bufferLen < setupPkt.length) ? bufferLen : setupPkt.length;
    req.param2 = (static_cast<uint32_t>(setupPkt.requestType) << 8) | setupPkt.request;
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL) return 0;
    uint32_t n = req.outVal1;
    if (n > bufferLen) n = bufferLen;
    if (n > 96u) n = 96u;
    if (buffer) {
        for (uint32_t i = 0; i < n; ++i) buffer[i] = req.payload[i];
    }
    if (lengthTransferred) *lengthTransferred = n;
    return 1;
}

__declspec(dllexport) int32_t WinUsb_WritePipe(
    void* ifaceHandle, uint8_t pipeId, uint8_t* buffer, uint32_t bufferLen,
    uint32_t* lengthTransferred, void*
) noexcept {
    if (!ifaceHandle || !buffer || bufferLen == 0u) return 0;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_WINUSB_PIPE_WRITE;
    req.handle = reinterpret_cast<uint64_t>(ifaceHandle);
    req.param1 = (bufferLen > 64u) ? 64u : bufferLen;
    req.param2 = pipeId;
    for (uint32_t i = 0; i < req.param1; ++i) req.payload[i] = buffer[i];
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL) return 0;
    if (lengthTransferred) *lengthTransferred = req.outVal1;
    return 1;
}

__declspec(dllexport) int32_t WinUsb_ReadPipe(
    void* ifaceHandle, uint8_t pipeId, uint8_t* buffer, uint32_t bufferLen,
    uint32_t* lengthTransferred, void*
) noexcept {
    if (!ifaceHandle || !buffer || bufferLen == 0u) return 0;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op     = micant::abi::MICA_M94_OP_WINUSB_PIPE_READ;
    req.handle = reinterpret_cast<uint64_t>(ifaceHandle);
    req.param1 = (bufferLen > 64u) ? 64u : bufferLen;
    req.param2 = pipeId;
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL) return 0;
    uint32_t n = req.outVal1;
    if (n > bufferLen) n = bufferLen;
    for (uint32_t i = 0; i < n; ++i) buffer[i] = req.payload[i];
    if (lengthTransferred) *lengthTransferred = n;
    return 1;
}

} // extern "C"
