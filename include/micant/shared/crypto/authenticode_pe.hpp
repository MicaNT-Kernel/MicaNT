// ============================================================================
// MicaNT: Freestanding PE/COFF Authenticode + ASN.1/DER X.509/PKCS#7
//         RSA-2048/SHA-256 Signature Verifier & UEFI Secure Boot db/dbx Engine
// (include/micant/shared/crypto/authenticode_pe.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 implementation (zero FPU/XMM,
//   zero heap allocations) shared between BOOTX64.EFI and ntoskrnl.exe:
//     1. Canonical Microsoft PE/COFF Authenticode SHA-256 Digest
//        (excludes OptionalHeader.CheckSum, IMAGE_DIRECTORY_ENTRY_SECURITY,
//         and trailing WIN_CERTIFICATE structure; hashes sorted PE sections)
//     2. Clean-Room ASN.1/DER Parser for WIN_CERTIFICATE (PKCS#7 SignedData),
//        SpcIndirectDataContent (1.3.6.1.4.1.311.2.1.4), embedded X.509 v3
//        Certificate (Subject CN + 2048-bit RSA SubjectPublicKeyInfo), and
//        SignerInfo 256-byte RSA-2048 encryptedDigest
//     3. Constant-Memory 2048-Bit Big-Integer Modular Exponentiation (e=65537)
//        + RFC 8017 EMSA-PKCS1-v1_5 SHA-256 DigestInfo Verification
//     4. UEFI 2.10 EFI_SIGNATURE_LIST (db / dbx) Enforcement Engine:
//        EFI_CERT_X509_GUID & EFI_CERT_SHA256_GUID (dbx revocation always wins!)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>

namespace micant::crypto::authenticode {

// UEFI 2.10 Spec Section 32.4.1 Signature Type GUIDs
struct EfiSigGuid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
    constexpr bool operator==(const EfiSigGuid& o) const noexcept {
        if (data1 != o.data1 || data2 != o.data2 || data3 != o.data3) return false;
        for (int i = 0; i < 8; ++i) if (data4[i] != o.data4[i]) return false;
        return true;
    }
};

// EFI_CERT_X509_GUID = { a5c059a1-94e4-4aa7-87b5-ab155c2bf072 }
inline constexpr EfiSigGuid kEfiCertX509Guid = {
    0xA5C059A1u, 0x94E4u, 0x4AA7u, { 0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72 }
};

// EFI_CERT_SHA256_GUID = { c1c41626-504c-4092-aca9-41f936934328 }
inline constexpr EfiSigGuid kEfiCertSha256Guid = {
    0xC1C41626u, 0x504Cu, 0x4092u, { 0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28 }
};

// ============================================================================
// Clean-Room Freestanding Streaming SHA-256 (FIPS 180-4, Zero FPU/XMM)
// ============================================================================
class Sha256 {
    uint32_t m_h[8]{};
    uint8_t  m_buf[64]{};
    uint64_t m_totalLen{0};
    size_t   m_bufLen{0};

    static constexpr uint32_t rotr(uint32_t x, uint32_t n) noexcept {
        return (x >> n) | (x << (32u - n));
    }

    void compress(const uint8_t block[64]) noexcept {
        static constexpr uint32_t K[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
        };
        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7u) ^ rotr(w[i - 15], 18u) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17u) ^ rotr(w[i - 2], 19u) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = m_h[0], b = m_h[1], c = m_h[2], d = m_h[3];
        uint32_t e = m_h[4], f = m_h[5], g = m_h[6], h = m_h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        m_h[0] += a; m_h[1] += b; m_h[2] += c; m_h[3] += d;
        m_h[4] += e; m_h[5] += f; m_h[6] += g; m_h[7] += h;
    }

public:
    Sha256() noexcept { init(); }

    void init() noexcept {
        m_h[0] = 0x6a09e667u; m_h[1] = 0xbb67ae85u; m_h[2] = 0x3c6ef372u; m_h[3] = 0xa54ff53au;
        m_h[4] = 0x510e527fu; m_h[5] = 0x9b05688cu; m_h[6] = 0x1f83d9abu; m_h[7] = 0x5be0cd19u;
        m_totalLen = 0;
        m_bufLen = 0;
    }

    void update(const void* data, size_t len) noexcept {
        const auto* p = static_cast<const uint8_t*>(data);
        m_totalLen += len;
        if (m_bufLen > 0) {
            size_t need = 64u - m_bufLen;
            size_t take = (len < need) ? len : need;
            std::memcpy(m_buf + m_bufLen, p, take);
            m_bufLen += take;
            p += take;
            len -= take;
            if (m_bufLen == 64u) {
                compress(m_buf);
                m_bufLen = 0;
            }
        }
        while (len >= 64u) {
            compress(p);
            p += 64u;
            len -= 64u;
        }
        if (len > 0) {
            std::memcpy(m_buf, p, len);
            m_bufLen = len;
        }
    }

    void finish(uint8_t out[32]) noexcept {
        uint64_t bitLen = m_totalLen * 8ULL;
        uint8_t pad = 0x80u;
        update(&pad, 1u);
        uint8_t zero[64]{};
        if (m_bufLen > 56u) {
            update(zero, 64u - m_bufLen);
        }
        update(zero, 56u - m_bufLen);
        uint8_t lenBe[8];
        for (int i = 0; i < 8; ++i) lenBe[i] = static_cast<uint8_t>((bitLen >> (56 - i * 8)) & 0xFFu);
        update(lenBe, 8u);
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((m_h[i] >> 24) & 0xFFu);
            out[i * 4 + 1] = static_cast<uint8_t>((m_h[i] >> 16) & 0xFFu);
            out[i * 4 + 2] = static_cast<uint8_t>((m_h[i] >> 8) & 0xFFu);
            out[i * 4 + 3] = static_cast<uint8_t>(m_h[i] & 0xFFu);
        }
    }

    static void hash(const void* data, size_t len, uint8_t out[32]) noexcept {
        Sha256 ctx;
        ctx.update(data, len);
        ctx.finish(out);
    }
};

// ============================================================================
// Constant-Memory 2048-Bit Big-Integer RSA-2048 Verification (e = 65537)
// Montgomery Multiplication in 64 x 32-bit limbs (16 squarings + 1 multiply!)
// ============================================================================
namespace rsa2048 {

inline constexpr size_t LIMBS = 64u; // 64 * 32 = 2048 bits

struct Big2048 {
    uint32_t d[LIMBS]{}; // Little-endian 32-bit limbs (d[0] = LSB)
};

inline void fromBigEndian256(Big2048& out, const uint8_t in[256]) noexcept {
    for (size_t i = 0; i < LIMBS; ++i) {
        size_t off = (LIMBS - 1u - i) * 4u;
        out.d[i] = (static_cast<uint32_t>(in[off + 0]) << 24) |
                   (static_cast<uint32_t>(in[off + 1]) << 16) |
                   (static_cast<uint32_t>(in[off + 2]) << 8) |
                   static_cast<uint32_t>(in[off + 3]);
    }
}

inline void toBigEndian256(const Big2048& in, uint8_t out[256]) noexcept {
    for (size_t i = 0; i < LIMBS; ++i) {
        size_t off = (LIMBS - 1u - i) * 4u;
        out[off + 0] = static_cast<uint8_t>((in.d[i] >> 24) & 0xFFu);
        out[off + 1] = static_cast<uint8_t>((in.d[i] >> 16) & 0xFFu);
        out[off + 2] = static_cast<uint8_t>((in.d[i] >> 8) & 0xFFu);
        out[off + 3] = static_cast<uint8_t>(in.d[i] & 0xFFu);
    }
}

inline int cmp(const Big2048& a, const Big2048& b) noexcept {
    for (size_t i = LIMBS; i > 0; --i) {
        if (a.d[i - 1u] != b.d[i - 1u]) return (a.d[i - 1u] > b.d[i - 1u]) ? 1 : -1;
    }
    return 0;
}

inline uint32_t subInPlace(Big2048& a, const Big2048& b) noexcept {
    uint64_t borrow = 0;
    for (size_t i = 0; i < LIMBS; ++i) {
        uint64_t diff = static_cast<uint64_t>(a.d[i]) - static_cast<uint64_t>(b.d[i]) - borrow;
        a.d[i] = static_cast<uint32_t>(diff & 0xFFFFFFFFULL);
        borrow = (diff >> 63) & 1ULL;
    }
    return static_cast<uint32_t>(borrow);
}

// Compute -n^(-1) mod 2^32 using Newton's method (n must be odd)
inline uint32_t montInv32(uint32_t n0) noexcept {
    uint32_t inv = 1u;
    for (int i = 0; i < 5; ++i) {
        inv = inv * (2u - n0 * inv);
    }
    return 0u - inv;
}

// CIOS Montgomery Multiplication: out = a * b * R^(-1) mod mod (R = 2^2048)
inline void montMul(Big2048& out, const Big2048& a, const Big2048& b, const Big2048& mod, uint32_t nPrime) noexcept {
    uint32_t t[LIMBS + 2u]{};
    for (size_t i = 0; i < LIMBS; ++i) {
        uint64_t carry = 0;
        uint64_t ai = a.d[i];
        for (size_t j = 0; j < LIMBS; ++j) {
            uint64_t prod = static_cast<uint64_t>(t[j]) + ai * static_cast<uint64_t>(b.d[j]) + carry;
            t[j] = static_cast<uint32_t>(prod & 0xFFFFFFFFULL);
            carry = prod >> 32;
        }
        uint64_t sum = static_cast<uint64_t>(t[LIMBS]) + carry;
        t[LIMBS] = static_cast<uint32_t>(sum & 0xFFFFFFFFULL);
        t[LIMBS + 1u] = static_cast<uint32_t>(sum >> 32);

        uint32_t m = t[0] * nPrime;
        uint64_t m64 = m;
        carry = (static_cast<uint64_t>(t[0]) + m64 * static_cast<uint64_t>(mod.d[0])) >> 32;
        for (size_t j = 1u; j < LIMBS; ++j) {
            uint64_t prod = static_cast<uint64_t>(t[j]) + m64 * static_cast<uint64_t>(mod.d[j]) + carry;
            t[j - 1u] = static_cast<uint32_t>(prod & 0xFFFFFFFFULL);
            carry = prod >> 32;
        }
        uint64_t top = static_cast<uint64_t>(t[LIMBS]) + carry;
        t[LIMBS - 1u] = static_cast<uint32_t>(top & 0xFFFFFFFFULL);
        t[LIMBS] = static_cast<uint32_t>(static_cast<uint64_t>(t[LIMBS + 1u]) + (top >> 32));
        t[LIMBS + 1u] = 0u;
    }

    for (size_t i = 0; i < LIMBS; ++i) out.d[i] = t[i];
    if (t[LIMBS] != 0u || cmp(out, mod) >= 0) {
        (void)subInPlace(out, mod);
    }
}

// Compute R^2 mod mod by repeated doubling (4096 shifts, < 0.2 ms!)
inline void computeR2Mod(Big2048& r2, const Big2048& mod) noexcept {
    r2 = Big2048{};
    r2.d[0] = 1u;
    for (uint32_t bit = 0; bit < 4096u; ++bit) {
        uint32_t carry = 0u;
        for (size_t i = 0; i < LIMBS; ++i) {
            uint32_t nextCarry = r2.d[i] >> 31;
            r2.d[i] = (r2.d[i] << 1) | carry;
            carry = nextCarry;
        }
        if (carry != 0u || cmp(r2, mod) >= 0) {
            (void)subInPlace(r2, mod);
        }
    }
}

// Verify RSA-2048 RSASSA-PKCS1-v1_5 SHA-256 signature with public exponent e = 65537
inline bool verifyPkcs1v15Sha256(
    const uint8_t modBe[256],
    uint32_t exp,
    const uint8_t sigBe[256],
    const uint8_t digest32[32]
) noexcept {
    if (exp != 65537u) return false;
    if ((modBe[255] & 1u) == 0u || (modBe[0] & 0x80u) == 0u) return false;

    Big2048 mod{}, sig{};
    fromBigEndian256(mod, modBe);
    fromBigEndian256(sig, sigBe);
    if (cmp(sig, mod) >= 0) return false;

    uint32_t nPrime = montInv32(mod.d[0]);
    Big2048 r2{};
    computeR2Mod(r2, mod);

    // Convert sig to Montgomery form: sigM = sig * R mod mod
    Big2048 sigM{}, acc{};
    montMul(sigM, sig, r2, mod, nPrime);
    acc = sigM;

    // Square 16 times -> acc = sig^(2^16) * R mod mod
    for (int i = 0; i < 16; ++i) {
        Big2048 tmp{};
        montMul(tmp, acc, acc, mod, nPrime);
        acc = tmp;
    }
    // Multiply by sigM -> acc = sig^(65537) * R mod mod
    Big2048 prodM{};
    montMul(prodM, acc, sigM, mod, nPrime);

    // Convert out of Montgomery form: res = prodM * 1 * R^(-1) mod mod
    Big2048 one{}, res{};
    one.d[0] = 1u;
    montMul(res, prodM, one, mod, nPrime);

    uint8_t em[256]{};
    toBigEndian256(res, em);

    // RFC 8017 Section 9.2 EMSA-PKCS1-v1_5 DigestInfo prefix for SHA-256 (19 bytes):
    // 30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20
    static constexpr uint8_t kDigestInfoSha256[19] = {
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
        0x00, 0x04, 0x20
    };
    // 256 - 2 (00 01) - 1 (00) - 19 (DigestInfo) - 32 (SHA256) = 202 bytes of 0xFF
    uint8_t diff = 0u;
    diff |= static_cast<uint8_t>(em[0] ^ 0x00u);
    diff |= static_cast<uint8_t>(em[1] ^ 0x01u);
    for (size_t i = 2u; i < 204u; ++i) diff |= static_cast<uint8_t>(em[i] ^ 0xFFu);
    diff |= static_cast<uint8_t>(em[204] ^ 0x00u);
    for (size_t i = 0; i < 19u; ++i) diff |= static_cast<uint8_t>(em[205u + i] ^ kDigestInfoSha256[i]);
    for (size_t i = 0; i < 32u; ++i) diff |= static_cast<uint8_t>(em[224u + i] ^ digest32[i]);
    return diff == 0u;
}

} // namespace rsa2048

// ============================================================================
// Clean-Room ASN.1 / DER Reader (RFC 5280 X.509 v3 + RFC 2315 PKCS#7 SignedData)
// ============================================================================
struct DerSlice {
    const uint8_t* ptr{nullptr};
    size_t         len{0};
};

inline bool derReadTlv(DerSlice& cur, uint8_t& outTag, DerSlice& outVal, DerSlice* outRawTlv = nullptr) noexcept {
    if (!cur.ptr || cur.len < 2u) return false;
    const uint8_t* start = cur.ptr;
    outTag = cur.ptr[0];
    uint8_t l0 = cur.ptr[1];
    size_t hdrLen = 2u;
    size_t valLen = 0u;
    if ((l0 & 0x80u) == 0u) {
        valLen = l0;
    } else {
        size_t nBytes = l0 & 0x7Fu;
        if (nBytes == 0u || nBytes > 4u || cur.len < 2u + nBytes) return false;
        for (size_t i = 0; i < nBytes; ++i) {
            valLen = (valLen << 8) | cur.ptr[2u + i];
        }
        hdrLen = 2u + nBytes;
    }
    if (hdrLen + valLen > cur.len) return false;
    outVal = { cur.ptr + hdrLen, valLen };
    if (outRawTlv) *outRawTlv = { start, hdrLen + valLen };
    cur.ptr += hdrLen + valLen;
    cur.len -= hdrLen + valLen;
    return true;
}

inline bool derExpectTag(DerSlice& cur, uint8_t tag, DerSlice& outVal, DerSlice* outRawTlv = nullptr) noexcept {
    uint8_t got = 0u;
    DerSlice saved = cur;
    if (!derReadTlv(cur, got, outVal, outRawTlv) || got != tag) {
        cur = saved;
        return false;
    }
    return true;
}

inline bool bytesEqualCt(const void* a, const void* b, size_t len) noexcept {
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = static_cast<const uint8_t*>(b);
    uint8_t diff = 0u;
    for (size_t i = 0; i < len; ++i) diff |= static_cast<uint8_t>(pa[i] ^ pb[i]);
    return diff == 0u;
}

inline bool oidEquals(const DerSlice& oidVal, const uint8_t* expected, size_t expectedLen) noexcept {
    if (oidVal.len != expectedLen) return false;
    return bytesEqualCt(oidVal.ptr, expected, expectedLen);
}

// ============================================================================
// Canonical Microsoft PE/COFF Authenticode Hash + PKCS#7/X.509 Verification Result
// ============================================================================
struct AuthenticodeVerifyResult {
    bool     secDirPresent{false};
    uint32_t certSizeBytes{0};
    uint32_t rsaKeyBits{0};
    bool     peHashMatched{false};
    bool     rsaSigVerified{false};
    bool     x509CertParsed{false};
    bool     dbAllowed{false};
    bool     dbxClean{true};
    uint8_t  computedPeSha256[32]{};
    uint8_t  signedPeSha256[32]{};
    uint8_t  certSha256[32]{};
    uint32_t dbEntriesChecked{0};
    uint32_t dbxEntriesChecked{0};
    char     signerSubject[48]{};
};

// Compute canonical Microsoft PE/COFF Authenticode SHA-256 hash & extract Security Directory location
inline bool computePeAuthenticodeSha256(
    const uint8_t* pe,
    size_t peSize,
    uint8_t outSha256[32],
    uint32_t& outSecFileOff,
    uint32_t& outSecSize
) noexcept {
    outSecFileOff = 0u;
    outSecSize    = 0u;
    if (!pe || peSize < 0x100u || pe[0] != 'M' || pe[1] != 'Z') return false;

    uint32_t peOff = 0u;
    std::memcpy(&peOff, pe + 0x3C, sizeof(uint32_t));
    if (peOff < 0x40u || peOff + 24u + 112u > peSize) return false;
    if (pe[peOff] != 'P' || pe[peOff + 1] != 'E' || pe[peOff + 2] != 0 || pe[peOff + 3] != 0) return false;

    uint16_t numSecs = 0u, optSize = 0u, optMagic = 0u;
    std::memcpy(&numSecs, pe + peOff + 6u, sizeof(uint16_t));
    std::memcpy(&optSize, pe + peOff + 20u, sizeof(uint16_t));
    size_t optOff = peOff + 24u;
    if (optOff + optSize > peSize || optSize < 152u) return false;
    std::memcpy(&optMagic, pe + optOff, sizeof(uint16_t));
    if (optMagic != 0x020Bu) return false; // PE32+

    size_t checksumOff = optOff + 64u;
    size_t secDirOff   = optOff + 112u + 4u * 8u; // DataDirectory[4] (IMAGE_DIRECTORY_ENTRY_SECURITY)
    uint32_t sizeOfHeaders = 0u, numRva = 0u;
    std::memcpy(&sizeOfHeaders, pe + optOff + 60u, sizeof(uint32_t));
    std::memcpy(&numRva, pe + optOff + 108u, sizeof(uint32_t));
    if (sizeOfHeaders > peSize || secDirOff + 8u > sizeOfHeaders || numRva <= 4u) return false;

    std::memcpy(&outSecFileOff, pe + secDirOff, sizeof(uint32_t));
    std::memcpy(&outSecSize,    pe + secDirOff + 4u, sizeof(uint32_t));
    if (outSecFileOff != 0u) {
        if (static_cast<uint64_t>(outSecFileOff) + outSecSize > peSize) return false;
    }

    Sha256 sha;
    // 1. Hash headers skipping CheckSum (4 B) & Security Directory (8 B)
    sha.update(pe, checksumOff);
    sha.update(pe + checksumOff + 4u, secDirOff - (checksumOff + 4u));
    sha.update(pe + secDirOff + 8u, sizeOfHeaders - (secDirOff + 8u));

    // 2. Collect and sort PE sections by PointerToRawData ascending (max 32 sections)
    struct SecSpan { uint32_t rawPtr; uint32_t rawSz; };
    SecSpan spans[32]{};
    size_t spanCount = 0u;
    size_t shOff = optOff + optSize;
    for (uint16_t i = 0; i < numSecs && spanCount < 32u; ++i) {
        if (shOff + (static_cast<size_t>(i) + 1u) * 40u > sizeOfHeaders) break;
        const uint8_t* sh = pe + shOff + static_cast<size_t>(i) * 40u;
        uint32_t rsz = 0u, rptr = 0u;
        std::memcpy(&rsz,  sh + 16u, sizeof(uint32_t));
        std::memcpy(&rptr, sh + 20u, sizeof(uint32_t));
        if (rsz == 0u || rptr == 0u) continue;
        if (static_cast<uint64_t>(rptr) + rsz > peSize) return false;
        spans[spanCount++] = { rptr, rsz };
    }
    for (size_t i = 0; i < spanCount; ++i) {
        for (size_t j = i + 1u; j < spanCount; ++j) {
            if (spans[j].rawPtr < spans[i].rawPtr) {
                SecSpan tmp = spans[i]; spans[i] = spans[j]; spans[j] = tmp;
            }
        }
    }
    size_t sumBytes = sizeOfHeaders;
    for (size_t i = 0; i < spanCount; ++i) {
        sha.update(pe + spans[i].rawPtr, spans[i].rawSz);
        size_t endPos = static_cast<size_t>(spans[i].rawPtr) + spans[i].rawSz;
        if (endPos > sumBytes) sumBytes = endPos;
    }

    // 3. Hash any trailing extra bytes outside the Security Directory (Authenticode spec step 15)
    size_t extraEnd = (outSecFileOff != 0u && outSecFileOff >= sumBytes) ? static_cast<size_t>(outSecFileOff) : peSize;
    if (extraEnd > sumBytes) {
        sha.update(pe + sumBytes, extraEnd - sumBytes);
    }
    sha.finish(outSha256);
    return true;
}

// Parse X.509 v3 DER certificate: extract Subject CN, 2048-bit RSA modulus & exponent
inline bool parseX509Rsa2048Cert(
    const DerSlice& certRaw,
    uint8_t outModulusBe[256],
    uint32_t& outExp,
    char outSubject[48]
) noexcept {
    outExp = 0u;
    outSubject[0] = '\0';
    DerSlice cur = certRaw;
    DerSlice certSeq{}, tbsSeq{};
    if (!derExpectTag(cur, 0x30u, certSeq)) return false;
    if (!derExpectTag(certSeq, 0x30u, tbsSeq)) return false;

    // Optional [0] EXPLICIT version
    if (tbsSeq.len > 0u && tbsSeq.ptr[0] == 0xA0u) {
        DerSlice v{}; uint8_t tag = 0u;
        if (!derReadTlv(tbsSeq, tag, v)) return false;
    }
    // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE)
    DerSlice tmp{};
    if (!derExpectTag(tbsSeq, 0x02u, tmp)) return false;
    if (!derExpectTag(tbsSeq, 0x30u, tmp)) return false;
    if (!derExpectTag(tbsSeq, 0x30u, tmp)) return false;
    if (!derExpectTag(tbsSeq, 0x30u, tmp)) return false;

    // subject (SEQUENCE of SET of SEQUENCE { OID, String })
    DerSlice subjSeq{};
    if (!derExpectTag(tbsSeq, 0x30u, subjSeq)) return false;
    static constexpr uint8_t kOidCn[3] = { 0x55, 0x04, 0x03 }; // 2.5.4.3 commonName
    while (subjSeq.len > 0u) {
        DerSlice rdnSet{};
        if (!derExpectTag(subjSeq, 0x31u, rdnSet)) break;
        while (rdnSet.len > 0u) {
            DerSlice atvSeq{}, oid{}, val{};
            uint8_t valTag = 0u;
            if (!derExpectTag(rdnSet, 0x30u, atvSeq)) break;
            if (!derExpectTag(atvSeq, 0x06u, oid)) break;
            if (!derReadTlv(atvSeq, valTag, val)) break;
            if (oidEquals(oid, kOidCn, sizeof(kOidCn)) && val.len > 0u) {
                size_t n = (val.len < 47u) ? val.len : 47u;
                std::memcpy(outSubject, val.ptr, n);
                outSubject[n] = '\0';
            }
        }
    }

    // subjectPublicKeyInfo (SEQUENCE { algorithm SEQUENCE, subjectPublicKey BIT STRING })
    DerSlice spkiSeq{}, algSeq{}, pubBits{};
    if (!derExpectTag(tbsSeq, 0x30u, spkiSeq)) return false;
    if (!derExpectTag(spkiSeq, 0x30u, algSeq)) return false;
    if (!derExpectTag(spkiSeq, 0x03u, pubBits)) return false;
    if (pubBits.len < 260u || pubBits.ptr[0] != 0x00u) return false;

    DerSlice rsaKeyWrap{ pubBits.ptr + 1u, pubBits.len - 1u };
    DerSlice rsaKeySeq{}, modInt{}, expInt{};
    if (!derExpectTag(rsaKeyWrap, 0x30u, rsaKeySeq)) return false;
    if (!derExpectTag(rsaKeySeq, 0x02u, modInt)) return false;
    if (!derExpectTag(rsaKeySeq, 0x02u, expInt)) return false;

    // Strip optional leading 0x00 sign byte on positive 2048-bit modulus
    if (modInt.len == 257u && modInt.ptr[0] == 0x00u) {
        modInt.ptr += 1u;
        modInt.len -= 1u;
    }
    if (modInt.len != 256u) return false;
    std::memcpy(outModulusBe, modInt.ptr, 256u);

    if (expInt.len == 0u || expInt.len > 4u) return false;
    uint32_t e = 0u;
    for (size_t i = 0; i < expInt.len; ++i) e = (e << 8) | expInt.ptr[i];
    outExp = e;
    return true;
}

// Parse UEFI 2.10 EFI_SIGNATURE_LIST buffer (db or dbx) and check image SHA-256 & X.509 cert
inline bool checkUefiSignatureList(
    const uint8_t* eslBuf,
    size_t eslLen,
    const uint8_t peSha256[32],
    const DerSlice& x509CertRaw,
    uint32_t& outEntryCount
) noexcept {
    outEntryCount = 0u;
    if (!eslBuf || eslLen < 28u) return false;
    bool matched = false;
    size_t off = 0u;
    while (off + 28u <= eslLen) {
        EfiSigGuid sigType{};
        uint32_t listSize = 0u, hdrSize = 0u, sigSize = 0u;
        std::memcpy(&sigType,  eslBuf + off + 0u, 16u);
        std::memcpy(&listSize, eslBuf + off + 16u, 4u);
        std::memcpy(&hdrSize,  eslBuf + off + 20u, 4u);
        std::memcpy(&sigSize,  eslBuf + off + 24u, 4u);
        if (listSize < 28u || off + listSize > eslLen || sigSize <= 16u) break;
        size_t dataStart = off + 28u + hdrSize;
        size_t listEnd   = off + listSize;
        if (dataStart > listEnd) break;
        for (size_t pos = dataStart; pos + sigSize <= listEnd; pos += sigSize) {
            outEntryCount++;
            const uint8_t* sigData = eslBuf + pos + 16u; // Skip 16-byte SignatureOwner GUID
            size_t sigDataLen = sigSize - 16u;
            if (sigType == kEfiCertSha256Guid && sigDataLen == 32u) {
                if (bytesEqualCt(sigData, peSha256, 32u)) matched = true;
            } else if (sigType == kEfiCertX509Guid && x509CertRaw.ptr && x509CertRaw.len == sigDataLen) {
                if (bytesEqualCt(sigData, x509CertRaw.ptr, sigDataLen)) matched = true;
            }
        }
        off += listSize;
    }
    return matched;
}

// End-to-End PE/COFF Authenticode PKCS#7 RSA-2048/SHA-256 + UEFI db/dbx Verifier
inline bool verifyPeAuthenticodeWithDb(
    const uint8_t* pe,
    size_t peSize,
    const uint8_t* dbEsl,
    size_t dbEslLen,
    const uint8_t* dbxEsl,
    size_t dbxEslLen,
    AuthenticodeVerifyResult& out
) noexcept {
    out = AuthenticodeVerifyResult{};
    uint32_t secOff = 0u, secSize = 0u;
    if (!computePeAuthenticodeSha256(pe, peSize, out.computedPeSha256, secOff, secSize)) return false;
    if (secOff == 0u || secSize < 16u || static_cast<uint64_t>(secOff) + secSize > peSize) return false;

    out.secDirPresent = true;
    out.certSizeBytes = secSize;

    // Parse WIN_CERTIFICATE header (dwLength:4, wRevision:2=0x0200, wCertificateType:2=0x0002)
    uint32_t winCertLen = 0u;
    uint16_t winCertRev = 0u, winCertType = 0u;
    std::memcpy(&winCertLen,  pe + secOff + 0u, 4u);
    std::memcpy(&winCertRev,  pe + secOff + 4u, 2u);
    std::memcpy(&winCertType, pe + secOff + 6u, 2u);
    if (winCertRev != 0x0200u || winCertType != 0x0002u || winCertLen < 16u || winCertLen > secSize) return false;

    // Parse PKCS#7 ContentInfo { contentType=signedData(1.2.840.113549.1.7.2), [0] EXPLICIT SignedData }
    static constexpr uint8_t kOidSignedData[9]  = { 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x02 };
    static constexpr uint8_t kOidSpcIndirect[10]= { 0x2B,0x06,0x01,0x04,0x01,0x82,0x37,0x02,0x01,0x04 };

    DerSlice pkcsCur{ pe + secOff + 8u, winCertLen - 8u };
    DerSlice contentInfo{}, ctOid{}, ctx0{}, signedData{};
    if (!derExpectTag(pkcsCur, 0x30u, contentInfo)) return false;
    if (!derExpectTag(contentInfo, 0x06u, ctOid) || !oidEquals(ctOid, kOidSignedData, sizeof(kOidSignedData))) return false;
    if (!derExpectTag(contentInfo, 0xA0u, ctx0)) return false;
    if (!derExpectTag(ctx0, 0x30u, signedData)) return false;

    // SignedData { version, digestAlgorithms SET, contentInfo SEQUENCE, [0] IMPLICIT certificates, signerInfos SET }
    DerSlice ver{}, digAlgs{}, encapCi{};
    if (!derExpectTag(signedData, 0x02u, ver)) return false;
    if (!derExpectTag(signedData, 0x31u, digAlgs)) return false;
    if (!derExpectTag(signedData, 0x30u, encapCi)) return false;

    // Extract SpcIndirectDataContent and its embedded PE Authenticode SHA-256 Digest!
    DerSlice spcOid{}, spcCtx0{}, spcBody{}, spcRaw{};
    if (!derExpectTag(encapCi, 0x06u, spcOid) || !oidEquals(spcOid, kOidSpcIndirect, sizeof(kOidSpcIndirect))) return false;
    if (!derExpectTag(encapCi, 0xA0u, spcCtx0)) return false;
    if (!derExpectTag(spcCtx0, 0x30u, spcBody, &spcRaw)) return false;

    // SpcIndirectDataContent { data SEQUENCE, messageDigest DigestInfo { algId SEQUENCE, digest OCTET STRING(32) } }
    DerSlice spcBodyOriginal = spcBody;
    DerSlice spcData{}, msgDigestSeq{}, digestAlgSeq{}, digestOctets{};
    if (!derExpectTag(spcBody, 0x30u, spcData)) return false;
    if (!derExpectTag(spcBody, 0x30u, msgDigestSeq)) return false;
    if (!derExpectTag(msgDigestSeq, 0x30u, digestAlgSeq)) return false;
    if (!derExpectTag(msgDigestSeq, 0x04u, digestOctets) || digestOctets.len != 32u) return false;
    std::memcpy(out.signedPeSha256, digestOctets.ptr, 32u);
    out.peHashMatched = bytesEqualCt(out.computedPeSha256, out.signedPeSha256, 32u);

    // Compute SHA-256 over the SpcIndirectDataContent inner DER bytes (RFC 2315 / Authenticode signature input)
    uint8_t spcContentHash[32]{};
    Sha256::hash(spcBodyOriginal.ptr, spcBodyOriginal.len, spcContentHash);

    // Extract embedded [0] IMPLICIT X.509 certificate
    DerSlice certsCtx0{}, x509Raw{};
    if (!derExpectTag(signedData, 0xA0u, certsCtx0)) return false;
    DerSlice certDummy{};
    if (!derExpectTag(certsCtx0, 0x30u, certDummy, &x509Raw)) return false;

    uint8_t modBe[256]{};
    uint32_t rsaExp = 0u;
    if (!parseX509Rsa2048Cert(x509Raw, modBe, rsaExp, out.signerSubject)) return false;
    out.x509CertParsed = true;
    out.rsaKeyBits     = 2048u;
    Sha256::hash(x509Raw.ptr, x509Raw.len, out.certSha256);

    // Extract SignerInfos SET -> SignerInfo SEQUENCE { version, issuerAndSerial, digAlg, digEncAlg, encryptedDigest }
    DerSlice signerInfosSet{}, signerInfo{}, tmp{};
    if (!derExpectTag(signedData, 0x31u, signerInfosSet)) return false;
    if (!derExpectTag(signerInfosSet, 0x30u, signerInfo)) return false;
    if (!derExpectTag(signerInfo, 0x02u, tmp)) return false; // version
    if (!derExpectTag(signerInfo, 0x30u, tmp)) return false; // issuerAndSerialNumber
    if (!derExpectTag(signerInfo, 0x30u, tmp)) return false; // digestAlgorithm
    // Optional [0] authenticatedAttributes (skip if absent)
    if (signerInfo.len > 0u && signerInfo.ptr[0] == 0xA0u) {
        uint8_t tag = 0u;
        if (!derReadTlv(signerInfo, tag, tmp)) return false;
    }
    if (!derExpectTag(signerInfo, 0x30u, tmp)) return false; // digestEncryptionAlgorithm
    DerSlice encDigest{};
    if (!derExpectTag(signerInfo, 0x04u, encDigest) || encDigest.len != 256u) return false;

    // 1. Cryptographically verify RSA-2048 PKCS#1 v1.5 SHA-256 signature!
    out.rsaSigVerified = rsa2048::verifyPkcs1v15Sha256(modBe, rsaExp, encDigest.ptr, spcContentHash);

    // 2. Enforce UEFI Secure Boot dbx (revocation ALWAYS wins!) then db (allowlist)
    bool inDbx = checkUefiSignatureList(dbxEsl, dbxEslLen, out.computedPeSha256, x509Raw, out.dbxEntriesChecked);
    out.dbxClean = !inDbx;
    bool inDb  = checkUefiSignatureList(dbEsl, dbEslLen, out.computedPeSha256, x509Raw, out.dbEntriesChecked);
    out.dbAllowed = (inDb && !inDbx);

    return out.peHashMatched && out.rsaSigVerified && out.x509CertParsed && out.dbAllowed && out.dbxClean;
}

} // namespace micant::crypto::authenticode
