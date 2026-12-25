// ============================================================================
// MicaNT: Sovereign System32 msdmo.dll (123rd Sovereign Known System32 DLL!)
// Zero direct syscalls: routes DirectX Media Object (DMO) operations via
// ntdll!NtDmoDdDcDciOpMica and heap via kernel32!LocalAlloc/LocalFree.
// Binary-exact <dmoreg.h> / <dmort.h> / 88-byte DMO_MEDIA_TYPE ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtDmoDdDcDciOpMica(
    micant::abi::MicaDmoDdDcDciOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void* LocalFree(void* hMem) noexcept;
}

namespace {

struct DmoGuid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};

struct DmoMediaType {
    DmoGuid  majortype;            // 0
    DmoGuid  subtype;              // 16
    int32_t  bFixedSizeSamples;    // 32
    int32_t  bTemporalCompression; // 36
    uint32_t lSampleSize;          // 40
    DmoGuid  formattype;           // 44
    uint32_t pad60;                // 60
    void*    pUnk;                 // 64
    uint32_t cbFormat;             // 72
    uint32_t pad76;                // 76
    uint8_t* pbFormat;             // 80
};
static_assert(sizeof(DmoMediaType) == 88u, "DMO_MEDIA_TYPE must be 88 bytes");

void noteDmoOp(uint32_t code) noexcept {
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic = micant::abi::MICA_M103_MAGIC;
    req.op    = micant::abi::MICA_M103_OP_DMO_NOTE;
    req.arg0  = code;
    (void)NtDmoDdDcDciOpMica(&req, sizeof(req));
}

void zeroMem(void* p, size_t n) noexcept {
    auto* b = static_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

void copyMem(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

void formatGuidAscii(const DmoGuid* g, char out[40]) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    auto putHex = [&](size_t& pos, uint32_t v, int nibs) {
        for (int i = nibs - 1; i >= 0; --i) out[pos++] = kHex[(v >> (i * 4)) & 0xFu];
    };
    size_t pos = 0;
    putHex(pos, g->data1, 8); out[pos++] = '-';
    putHex(pos, g->data2, 4); out[pos++] = '-';
    putHex(pos, g->data3, 4); out[pos++] = '-';
    putHex(pos, g->data4[0], 2); putHex(pos, g->data4[1], 2); out[pos++] = '-';
    for (int k = 2; k < 8; ++k) putHex(pos, g->data4[k], 2);
    out[pos] = '\0';
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) int32_t MoInitMediaType(DmoMediaType* pmt, uint32_t cbFormat) noexcept {
    if (!pmt) return static_cast<int32_t>(0x80004003u); // E_POINTER
    zeroMem(pmt, sizeof(*pmt));
    if (cbFormat > 0u) {
        void* buf = LocalAlloc(0x0040u, cbFormat);
        if (!buf) return static_cast<int32_t>(0x8007000Eu); // E_OUTOFMEMORY
        pmt->cbFormat = cbFormat;
        pmt->pbFormat = static_cast<uint8_t*>(buf);
    }
    noteDmoOp(1u);
    return 0;
}

__declspec(dllexport) int32_t MoFreeMediaType(DmoMediaType* pmt) noexcept {
    if (!pmt) return static_cast<int32_t>(0x80004003u);
    if (pmt->pbFormat) {
        LocalFree(pmt->pbFormat);
        pmt->pbFormat = nullptr;
    }
    pmt->cbFormat = 0u;
    pmt->pUnk = nullptr;
    noteDmoOp(2u);
    return 0;
}

__declspec(dllexport) int32_t MoCreateMediaType(DmoMediaType** ppmt, uint32_t cbFormat) noexcept {
    if (!ppmt) return static_cast<int32_t>(0x80004003u);
    *ppmt = nullptr;
    auto* mt = static_cast<DmoMediaType*>(LocalAlloc(0x0040u, sizeof(DmoMediaType)));
    if (!mt) return static_cast<int32_t>(0x8007000Eu);
    int32_t hr = MoInitMediaType(mt, cbFormat);
    if (hr != 0) {
        LocalFree(mt);
        return hr;
    }
    *ppmt = mt;
    return 0;
}

__declspec(dllexport) int32_t MoDeleteMediaType(DmoMediaType* pmt) noexcept {
    if (!pmt) return static_cast<int32_t>(0x80004003u);
    (void)MoFreeMediaType(pmt);
    LocalFree(pmt);
    return 0;
}

__declspec(dllexport) int32_t MoCopyMediaType(DmoMediaType* pmtDest, const DmoMediaType* pmtSrc) noexcept {
    if (!pmtDest || !pmtSrc) return static_cast<int32_t>(0x80004003u);
    copyMem(pmtDest, pmtSrc, sizeof(DmoMediaType));
    pmtDest->pUnk = nullptr;
    pmtDest->pbFormat = nullptr;
    pmtDest->cbFormat = 0u;
    if (pmtSrc->cbFormat > 0u && pmtSrc->pbFormat) {
        void* buf = LocalAlloc(0x0040u, pmtSrc->cbFormat);
        if (!buf) return static_cast<int32_t>(0x8007000Eu);
        copyMem(buf, pmtSrc->pbFormat, pmtSrc->cbFormat);
        pmtDest->pbFormat = static_cast<uint8_t*>(buf);
        pmtDest->cbFormat = pmtSrc->cbFormat;
    }
    noteDmoOp(3u);
    return 0;
}

__declspec(dllexport) int32_t MoDuplicateMediaType(DmoMediaType** ppmtDest, const DmoMediaType* pmtSrc) noexcept {
    if (!ppmtDest || !pmtSrc) return static_cast<int32_t>(0x80004003u);
    *ppmtDest = nullptr;
    auto* mt = static_cast<DmoMediaType*>(LocalAlloc(0x0040u, sizeof(DmoMediaType)));
    if (!mt) return static_cast<int32_t>(0x8007000Eu);
    int32_t hr = MoCopyMediaType(mt, pmtSrc);
    if (hr != 0) {
        LocalFree(mt);
        return hr;
    }
    *ppmtDest = mt;
    return 0;
}

__declspec(dllexport) int32_t DMOGuidToStrA(char* szStr, const DmoGuid* pguid) noexcept {
    if (!szStr || !pguid) return static_cast<int32_t>(0x80004003u);
    formatGuidAscii(pguid, szStr);
    noteDmoOp(4u);
    return 0;
}

__declspec(dllexport) int32_t DMOGuidToStrW(uint16_t* wszStr, const DmoGuid* pguid) noexcept {
    if (!wszStr || !pguid) return static_cast<int32_t>(0x80004003u);
    char tmp[40]{};
    formatGuidAscii(pguid, tmp);
    for (size_t i = 0; i < 37u; ++i) wszStr[i] = static_cast<uint16_t>(static_cast<uint8_t>(tmp[i]));
    noteDmoOp(5u);
    return 0;
}

__declspec(dllexport) int32_t DMOGetName(const DmoGuid* clsidDMO, uint16_t szName[80]) noexcept {
    if (!clsidDMO || !szName) return static_cast<int32_t>(0x80004003u);
    static constexpr char kName[] = "MicaNT Sovereign DMO Codec";
    size_t i = 0;
    while (kName[i] != '\0' && i < 79u) { szName[i] = static_cast<uint16_t>(kName[i]); ++i; }
    szName[i] = 0u;
    noteDmoOp(6u);
    return 0;
}

__declspec(dllexport) int32_t DMOUnregister(const DmoGuid* clsidDMO, const DmoGuid* guidCategory) noexcept {
    if (!clsidDMO || !guidCategory) return static_cast<int32_t>(0x80004003u);
    noteDmoOp(7u);
    return 0;
}

} // extern "C"
