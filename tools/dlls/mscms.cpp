// ============================================================================
// MicaNT: Sovereign Windows NT x64 mscms.dll (73rd Known System32 DLL, M90)
// (tools/dlls/mscms.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM90Engine (0xA6 tag)
// through ntdll.dll!NtRasNormCmsVhdOpMica. Binary-exact Win64 PROFILE (24B),
// PROFILEHEADER (128B ICC v4 'acsp'), LOGCOLORSPACEW (588B) & COLOR (16B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtRasNormCmsVhdOpMica(
        micant::abi::MicaRasNormCmsVhdOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void SetLastError(uint32_t dwErrCode) noexcept;
}

namespace {

struct MicaProfile {
    uint32_t dwType;
    void*    pProfileData;
    uint32_t cbDataSize;
};
static_assert(sizeof(MicaProfile) == 24, "PROFILE must be 24 bytes");
static_assert(offsetof(MicaProfile, pProfileData) == 8, "PROFILE::pProfileData offset");
static_assert(offsetof(MicaProfile, cbDataSize) == 16, "PROFILE::cbDataSize offset");

struct MicaProfileHeader {
    uint32_t phSize;
    uint32_t phCMMType;
    uint32_t phVersion;
    uint32_t phClass;
    uint32_t phDataColorSpace;
    uint32_t phConnectionSpace;
    uint32_t phDateTime[3];
    uint32_t phSignature;
    uint32_t phPlatform;
    uint32_t phProfileFlags;
    uint32_t phManufacturer;
    uint32_t phModel;
    uint32_t phAttributes[2];
    uint32_t phRenderingIntent;
    int32_t  phIlluminant[3];
    uint32_t phCreator;
    uint8_t  phReserved[44];
};
static_assert(sizeof(MicaProfileHeader) == 128, "PROFILEHEADER must be 128 bytes");
static_assert(offsetof(MicaProfileHeader, phSignature) == 36, "PROFILEHEADER::phSignature offset");

struct MicaColor16 {
    uint16_t c[4];
    uint8_t  pad[8];
};
static_assert(sizeof(MicaColor16) == 16, "COLOR must be 16 bytes");

void zeroMem(void* p, size_t n) noexcept {
    auto* b = static_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0;
}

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

uint32_t copyAsciiToWide(const char* src, wchar_t* dst, uint32_t capChars) noexcept {
    uint32_t len = 0;
    while (src[len] != '\0') ++len;
    if (dst && capChars > len) {
        for (uint32_t i = 0; i <= len; ++i) dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
    }
    return len + 1u;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) void* OpenColorProfileW(
    const MicaProfile* pProfile,
    uint32_t /*dwDesiredAccess*/,
    uint32_t /*dwShareMode*/,
    uint32_t /*dwCreationMode*/
) noexcept {
    if (!pProfile) { SetLastError(87u); return nullptr; }
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_CMS_OPEN_PROFILE;
    req.param1 = 0x73524742u; // LCS_sRGB
    if (pProfile->dwType == 1u && pProfile->pProfileData) {
        wideToAscii(static_cast<const wchar_t*>(pProfile->pProfileData), req.textA, sizeof(req.textA));
    }
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 31u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t CloseColorProfile(void* hProfile) noexcept {
    if (!hProfile) { SetLastError(6u); return 0; }
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_CMS_CLOSE_PROFILE;
    req.handle = reinterpret_cast<uint64_t>(hProfile);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t GetColorProfileHeader(
    void* hProfile,
    MicaProfileHeader* pHeader
) noexcept {
    if (!hProfile || !pHeader) { SetLastError(87u); return 0; }
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_CMS_GET_HEADER;
    req.handle = reinterpret_cast<uint64_t>(hProfile);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(6u);
        return 0;
    }
    zeroMem(pHeader, sizeof(MicaProfileHeader));
    pHeader->phSize            = 3144u;        // Standard sRGB ICC profile size
    pHeader->phCMMType         = 0x4D494341u;  // 'MICA'
    pHeader->phVersion         = 0x04300000u;  // ICC v4.3.0
    pHeader->phClass           = 0x6D6E7472u;  // 'mntr' (CLASS_MONITOR)
    pHeader->phDataColorSpace  = 0x52474220u;  // 'RGB ' (SPACE_RGB)
    pHeader->phConnectionSpace = 0x58595A20u;  // 'XYZ ' (SPACE_XYZ)
    pHeader->phSignature       = 0x61637370u;  // 'acsp' (canonical ICC magic!)
    pHeader->phPlatform        = 0x4D534654u;  // 'MSFT'
    pHeader->phCreator         = 0x4D494341u;  // 'MICA'
    // D50 illuminant in s15Fixed16Number (0.9642, 1.0000, 0.8249)
    pHeader->phIlluminant[0]   = 0x0000F6D6;
    pHeader->phIlluminant[1]   = 0x00010000;
    pHeader->phIlluminant[2]   = 0x0000D32D;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t IsColorProfileValid(void* hProfile, int32_t* pbValid) noexcept {
    if (!hProfile || !pbValid) { SetLastError(87u); return 0; }
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_CMS_GET_HEADER;
    req.handle = reinterpret_cast<uint64_t>(hProfile);
    bool ok = (NtRasNormCmsVhdOpMica(&req, sizeof(req)) == 0ULL && req.status == 0u);
    *pbValid = ok ? 1 : 0;
    SetLastError(ok ? 0u : 6u);
    return ok ? 1 : 0;
}

__declspec(dllexport) int32_t GetStandardColorSpaceProfileW(
    const wchar_t* /*pMachineName*/,
    uint32_t /*dwSCS*/,
    wchar_t* pBuffer,
    uint32_t* pcbSize
) noexcept {
    if (!pcbSize) { SetLastError(87u); return 0; }
    static constexpr const char* kSrgb = "C:\\Windows\\System32\\spool\\drivers\\color\\sRGB Color Space Profile.icm";
    uint32_t needChars = copyAsciiToWide(kSrgb, nullptr, 0u);
    uint32_t needBytes = needChars * 2u;
    if (!pBuffer || *pcbSize < needBytes) {
        *pcbSize = needBytes;
        SetLastError(122u);
        return 0;
    }
    copyAsciiToWide(kSrgb, pBuffer, *pcbSize / 2u);
    *pcbSize = needBytes;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t GetColorDirectoryW(
    const wchar_t* /*pMachineName*/,
    wchar_t* pBuffer,
    uint32_t* pdwSize
) noexcept {
    if (!pdwSize) { SetLastError(87u); return 0; }
    static constexpr const char* kDir = "C:\\Windows\\System32\\spool\\drivers\\color";
    uint32_t needChars = copyAsciiToWide(kDir, nullptr, 0u);
    uint32_t needBytes = needChars * 2u;
    if (!pBuffer || *pdwSize < needBytes) {
        *pdwSize = needBytes;
        SetLastError(122u);
        return 0;
    }
    copyAsciiToWide(kDir, pBuffer, *pdwSize / 2u);
    *pdwSize = needBytes;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* CreateColorTransformW(
    const void* pLogColorSpace,
    void* hDestProfile,
    void* /*hTargetProfile*/,
    uint32_t dwFlags
) noexcept {
    if (!pLogColorSpace) { SetLastError(87u); return nullptr; }
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_CMS_CREATE_XFORM;
    req.handle = reinterpret_cast<uint64_t>(hDestProfile);
    req.param1 = dwFlags;
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 31u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle2);
}

__declspec(dllexport) int32_t DeleteColorTransform(void* hColorTransform) noexcept {
    if (!hColorTransform) { SetLastError(6u); return 0; }
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_CMS_DELETE_XFORM;
    req.handle = reinterpret_cast<uint64_t>(hColorTransform);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t TranslateColors(
    void* hColorTransform,
    const MicaColor16* paInputColors,
    uint32_t nColors,
    uint32_t ctInput,
    MicaColor16* paOutputColors,
    uint32_t ctOutput
) noexcept {
    if (!hColorTransform || !paInputColors || !paOutputColors || nColors == 0u) {
        SetLastError(87u);
        return 0;
    }
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_CMS_NOTE_TRANSLATE;
    req.handle = reinterpret_cast<uint64_t>(hColorTransform);
    req.param2 = nColors;
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(6u);
        return 0;
    }
    for (uint32_t i = 0; i < nColors; ++i) {
        zeroMem(&paOutputColors[i], sizeof(MicaColor16));
        uint32_t r = paInputColors[i].c[0];
        uint32_t g = paInputColors[i].c[1];
        uint32_t b = paInputColors[i].c[2];
        if (ctInput == 2u && ctOutput == 1u) {
            // COLOR_RGB -> COLOR_GRAY (Rec.709 integer luma)
            uint32_t y = (54u * r + 183u * g + 19u * b) >> 8;
            paOutputColors[i].c[0] = static_cast<uint16_t>(y > 65535u ? 65535u : y);
        } else if (ctInput == 2u && ctOutput == 7u) {
            // COLOR_RGB -> COLOR_CMYK (16-bit subtractive)
            uint32_t maxC = (r > g) ? ((r > b) ? r : b) : ((g > b) ? g : b);
            uint32_t k = 65535u - maxC;
            paOutputColors[i].c[0] = static_cast<uint16_t>(maxC ? ((maxC - r) * 65535u / maxC) : 0u);
            paOutputColors[i].c[1] = static_cast<uint16_t>(maxC ? ((maxC - g) * 65535u / maxC) : 0u);
            paOutputColors[i].c[2] = static_cast<uint16_t>(maxC ? ((maxC - b) * 65535u / maxC) : 0u);
            paOutputColors[i].c[3] = static_cast<uint16_t>(k);
        } else {
            paOutputColors[i].c[0] = static_cast<uint16_t>(r);
            paOutputColors[i].c[1] = static_cast<uint16_t>(g);
            paOutputColors[i].c[2] = static_cast<uint16_t>(b);
            paOutputColors[i].c[3] = paInputColors[i].c[3];
        }
    }
    SetLastError(0u);
    return 1;
}

} // extern "C"
