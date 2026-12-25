// ============================================================================
// MicaNT: Sovereign Windows NT x64 virtdisk.dll (74th Known System32 DLL, M90)
// (tools/dlls/virtdisk.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM90Engine (0xA8 tag)
// through ntdll.dll!NtRasNormCmsVhdOpMica. Binary-exact Win64
// VIRTUAL_STORAGE_TYPE (20B), CREATE_VIRTUAL_DISK_PARAMETERS (128B),
// OPEN_VIRTUAL_DISK_PARAMETERS (28B), GET_VIRTUAL_DISK_INFO (32B).
// Handles returned by CreateVirtualDisk/OpenVirtualDisk close natively via
// CloseHandle() on both BSP and AP cores!
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtRasNormCmsVhdOpMica(
        micant::abi::MicaRasNormCmsVhdOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

struct MicaVirtualStorageType {
    uint32_t DeviceId; // 2=VHD, 3=VHDX
    uint8_t  VendorId[16];
};
static_assert(sizeof(MicaVirtualStorageType) == 20, "VIRTUAL_STORAGE_TYPE must be 20 bytes");

struct MicaCreateVirtualDiskParams {
    uint32_t Version;
    uint32_t pad0;
    uint8_t  UniqueId[16];
    uint64_t MaximumSize;        // offset 24 for BOTH Version1 and Version2!
    uint32_t BlockSizeInBytes;   // offset 32 (V1)
    uint32_t SectorSizeInBytes;  // offset 36 (V1)
    uint8_t  rest[128 - 40];
};
static_assert(sizeof(MicaCreateVirtualDiskParams) == 128, "CREATE_VIRTUAL_DISK_PARAMETERS must be 128 bytes");
static_assert(offsetof(MicaCreateVirtualDiskParams, MaximumSize) == 24, "MaximumSize offset");
static_assert(offsetof(MicaCreateVirtualDiskParams, BlockSizeInBytes) == 32, "BlockSizeInBytes offset");
static_assert(offsetof(MicaCreateVirtualDiskParams, SectorSizeInBytes) == 36, "SectorSizeInBytes offset");

struct MicaGetVirtualDiskInfo {
    uint32_t Version; // 1=SIZE, 2=IDENTIFIER
    uint32_t pad0;
    union {
        struct {
            uint64_t VirtualSize;
            uint64_t PhysicalSize;
            uint32_t BlockSize;
            uint32_t SectorSize;
        } Size;
        uint8_t Identifier[16];
    };
};
static_assert(sizeof(MicaGetVirtualDiskInfo) == 32, "GET_VIRTUAL_DISK_INFO must be 32 bytes");
static_assert(offsetof(MicaGetVirtualDiskInfo, Size.VirtualSize) == 8, "Size.VirtualSize offset");
static_assert(offsetof(MicaGetVirtualDiskInfo, Size.PhysicalSize) == 16, "Size.PhysicalSize offset");
static_assert(offsetof(MicaGetVirtualDiskInfo, Size.BlockSize) == 24, "Size.BlockSize offset");
static_assert(offsetof(MicaGetVirtualDiskInfo, Size.SectorSize) == 28, "Size.SectorSize offset");

struct MicaSetVirtualDiskInfo {
    uint32_t Version; // 2=IDENTIFIER, 4=PHYSICAL_SECTOR_SIZE
    uint32_t pad0;
    union {
        uint8_t  UniqueIdentifier[16];
        uint32_t PhysicalSectorSize;
    };
};

void wideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != 0) {
            uint16_t c = static_cast<uint16_t>(src[i]);
            dst[i] = (c < 128u) ? static_cast<char>(c) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t CreateVirtualDisk(
    const MicaVirtualStorageType* VirtualStorageType,
    const wchar_t* Path,
    uint32_t /*VirtualDiskAccessMask*/,
    void* /*SecurityDescriptor*/,
    uint32_t /*Flags*/,
    uint32_t /*ProviderSpecificFlags*/,
    const MicaCreateVirtualDiskParams* Parameters,
    void* /*Overlapped*/,
    void** Handle
) noexcept {
    if (!VirtualStorageType || !Path || !Parameters || !Handle) return 87u;
    *Handle = nullptr;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op     = micant::abi::MICA_M90_OP_VHD_CREATE;
    req.flags  = VirtualStorageType->DeviceId;
    req.val64  = Parameters->MaximumSize;
    req.param1 = (Parameters->Version == 1u) ? Parameters->BlockSizeInBytes : 0u;
    req.param2 = (Parameters->Version == 1u) ? Parameters->SectorSizeInBytes : 0u;
    wideToAscii(Path, req.textA, sizeof(req.textA));
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    if (req.status != 0u) return req.status;
    *Handle = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t OpenVirtualDisk(
    const MicaVirtualStorageType* VirtualStorageType,
    const wchar_t* Path,
    uint32_t /*VirtualDiskAccessMask*/,
    uint32_t /*Flags*/,
    const void* /*Parameters*/,
    void** Handle
) noexcept {
    if (!VirtualStorageType || !Path || !Handle) return 87u;
    *Handle = nullptr;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op    = micant::abi::MICA_M90_OP_VHD_OPEN;
    req.flags = VirtualStorageType->DeviceId;
    wideToAscii(Path, req.textA, sizeof(req.textA));
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    if (req.status != 0u) return req.status;
    *Handle = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t AttachVirtualDisk(
    void* VirtualDiskHandle,
    void* /*SecurityDescriptor*/,
    uint32_t Flags,
    uint32_t /*ProviderSpecificFlags*/,
    const void* /*Parameters*/,
    void* /*Overlapped*/
) noexcept {
    if (!VirtualDiskHandle) return 6u;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_VHD_ATTACH;
    req.handle = reinterpret_cast<uint64_t>(VirtualDiskHandle);
    req.flags = Flags;
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    return req.status;
}

__declspec(dllexport) uint32_t DetachVirtualDisk(
    void* VirtualDiskHandle,
    uint32_t Flags,
    uint32_t /*ProviderSpecificFlags*/
) noexcept {
    if (!VirtualDiskHandle) return 6u;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_VHD_DETACH;
    req.handle = reinterpret_cast<uint64_t>(VirtualDiskHandle);
    req.flags = Flags;
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    return req.status;
}

__declspec(dllexport) uint32_t GetVirtualDiskInformation(
    void* VirtualDiskHandle,
    uint32_t* VirtualDiskInfoSize,
    MicaGetVirtualDiskInfo* VirtualDiskInfo,
    uint32_t* SizeUsed
) noexcept {
    if (!VirtualDiskHandle || !VirtualDiskInfoSize || !VirtualDiskInfo) return 87u;
    if (*VirtualDiskInfoSize < sizeof(MicaGetVirtualDiskInfo)) {
        *VirtualDiskInfoSize = sizeof(MicaGetVirtualDiskInfo);
        return 122u;
    }
    uint8_t guid[16]{};
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_VHD_GET_INFO;
    req.handle = reinterpret_cast<uint64_t>(VirtualDiskHandle);
    req.outBufVa = reinterpret_cast<uint64_t>(guid);
    req.outBufBytes = sizeof(guid);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    if (req.status != 0u) return req.status;
    if (VirtualDiskInfo->Version == 1u) {
        VirtualDiskInfo->Size.VirtualSize  = req.val64;
        VirtualDiskInfo->Size.PhysicalSize = req.handle2;
        VirtualDiskInfo->Size.BlockSize    = req.param1;
        VirtualDiskInfo->Size.SectorSize   = req.param2;
    } else if (VirtualDiskInfo->Version == 2u) {
        for (int g = 0; g < 16; ++g) VirtualDiskInfo->Identifier[g] = guid[g];
    } else {
        return 87u;
    }
    if (SizeUsed) *SizeUsed = sizeof(MicaGetVirtualDiskInfo);
    return 0u;
}

__declspec(dllexport) uint32_t SetVirtualDiskInformation(
    void* VirtualDiskHandle,
    const MicaSetVirtualDiskInfo* VirtualDiskInfo
) noexcept {
    if (!VirtualDiskHandle || !VirtualDiskInfo) return 87u;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_VHD_SET_INFO;
    req.handle = reinterpret_cast<uint64_t>(VirtualDiskHandle);
    if (VirtualDiskInfo->Version == 2u) {
        req.inBufVa = reinterpret_cast<uint64_t>(VirtualDiskInfo->UniqueIdentifier);
        req.inBufBytes = 16u;
    } else if (VirtualDiskInfo->Version == 4u) {
        req.param2 = VirtualDiskInfo->PhysicalSectorSize;
    } else {
        return 87u;
    }
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    return req.status;
}

__declspec(dllexport) uint32_t GetVirtualDiskPhysicalPath(
    void* VirtualDiskHandle,
    uint32_t* DiskPathSizeInBytes,
    wchar_t* DiskPath
) noexcept {
    if (!VirtualDiskHandle || !DiskPathSizeInBytes) return 87u;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_VHD_GET_PHYS_PATH;
    req.handle = reinterpret_cast<uint64_t>(VirtualDiskHandle);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    if (req.status != 0u) return req.status;
    uint32_t len = 0u;
    while (req.textA[len] != '\0') ++len;
    uint32_t needBytes = (len + 1u) * 2u;
    if (!DiskPath || *DiskPathSizeInBytes < needBytes) {
        *DiskPathSizeInBytes = needBytes;
        return 122u;
    }
    for (uint32_t i = 0; i <= len; ++i) DiskPath[i] = static_cast<wchar_t>(static_cast<uint8_t>(req.textA[i]));
    *DiskPathSizeInBytes = needBytes;
    return 0u;
}

__declspec(dllexport) uint32_t CompactVirtualDisk(
    void* VirtualDiskHandle,
    uint32_t Flags,
    const void* /*Parameters*/,
    void* /*Overlapped*/
) noexcept {
    if (!VirtualDiskHandle) return 6u;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_VHD_COMPACT;
    req.handle = reinterpret_cast<uint64_t>(VirtualDiskHandle);
    req.flags = Flags;
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    return req.status;
}

} // extern "C"
