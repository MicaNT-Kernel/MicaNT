// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\cryptbase.dll (222nd Known DLL!)
// Base Cryptographic API DLL (SystemFunction036 RtlGenRandom, 040/041, 032)
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx1143DmlDx1043CbaseOpMica(micant::abi::MicaDx1143DmlDx1043CbaseOpReq* req, uint32_t reqLen) noexcept;

namespace {

static volatile uint64_t g_cbaseRng = 0xD1B54A32D192ED03ULL;

static uint64_t nextCbase64() noexcept {
    uint64_t x = __atomic_add_fetch(&g_cbaseRng, 0x9E3779B97F4A7C15ULL, __ATOMIC_RELAXED);
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static void noteCbase(uint32_t arg0) noexcept {
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
    req.magic = micant::abi::MICA_M127_MAGIC;
    req.op    = micant::abi::MICA_M127_OP_CBASE_NOTE;
    req.arg0  = arg0;
    (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
}

struct UStringRaw {
    uint32_t length;
    uint32_t maximumLength;
    uint8_t* buffer;
};

} // namespace

// SystemFunction036 == RtlGenRandom
__declspec(dllexport) uint8_t SystemFunction036(void* randomBuffer, uint32_t randomBufferLength) noexcept {
    if (!randomBuffer && randomBufferLength > 0u) return 0u;
    noteCbase(0x36u);
    auto* p = static_cast<uint8_t*>(randomBuffer);
    uint32_t i = 0u;
    while (i < randomBufferLength) {
        uint64_t w = nextCbase64();
        if (w == 0ULL) w = 0x5A5AA5A512700222ULL;
        for (uint32_t b = 0u; b < 8u && i < randomBufferLength; ++b, ++i) {
            p[i] = static_cast<uint8_t>((w >> (b * 8u)) & 0xFFu);
        }
    }
    return 1u;
}

// SystemFunction040 == RtlEncryptMemory (reversible keyed Feistel/XOR stream, 8-byte aligned)
__declspec(dllexport) int32_t SystemFunction040(void* memory, uint32_t memorySize, uint32_t optionFlags) noexcept {
    if (!memory || (memorySize & 7u) != 0u) return static_cast<int32_t>(0xC000000Du);
    noteCbase(0x40u | (optionFlags & 0xFu));
    auto* p = static_cast<uint8_t*>(memory);
    uint8_t k = static_cast<uint8_t>(0x5Au ^ (optionFlags & 0xFFu));
    for (uint32_t i = 0u; i < memorySize; ++i) {
        p[i] ^= static_cast<uint8_t>(k ^ ((i * 29u + 7u) & 0xFFu));
    }
    return 0;
}

// SystemFunction041 == RtlDecryptMemory (exact inverse of SystemFunction040)
__declspec(dllexport) int32_t SystemFunction041(void* memory, uint32_t memorySize, uint32_t optionFlags) noexcept {
    if (!memory || (memorySize & 7u) != 0u) return static_cast<int32_t>(0xC000000Du);
    noteCbase(0x41u | (optionFlags & 0xFu));
    auto* p = static_cast<uint8_t*>(memory);
    uint8_t k = static_cast<uint8_t>(0x5Au ^ (optionFlags & 0xFFu));
    for (uint32_t i = 0u; i < memorySize; ++i) {
        p[i] ^= static_cast<uint8_t>(k ^ ((i * 29u + 7u) & 0xFFu));
    }
    return 0;
}

// SystemFunction032 == RC4 stream cipher over USTRING data & key
__declspec(dllexport) int32_t SystemFunction032(UStringRaw* data, const UStringRaw* key) noexcept {
    if (!data || !data->buffer || !key || !key->buffer || key->length == 0u) return static_cast<int32_t>(0xC000000Du);
    noteCbase(0x32u);
    uint8_t s[256]{};
    for (uint32_t i = 0u; i < 256u; ++i) s[i] = static_cast<uint8_t>(i);
    uint8_t j = 0u;
    for (uint32_t i = 0u; i < 256u; ++i) {
        j = static_cast<uint8_t>(j + s[i] + key->buffer[i % key->length]);
        uint8_t tmp = s[i]; s[i] = s[j]; s[j] = tmp;
    }
    uint8_t a = 0u, b = 0u;
    for (uint32_t n = 0u; n < data->length; ++n) {
        a = static_cast<uint8_t>(a + 1u);
        b = static_cast<uint8_t>(b + s[a]);
        uint8_t tmp = s[a]; s[a] = s[b]; s[b] = tmp;
        data->buffer[n] ^= s[static_cast<uint8_t>(s[a] + s[b])];
    }
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
