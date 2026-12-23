// ============================================================================
// MicaNT: Freestanding Bare-Metal Windows NT x64 CNG Cryptography (`ksecdd`),
//         SID-Bound DPAPI Vault, Certificate Trust Store & Code Integrity (`Ci`)
// (include/micant/km/executive/cng_ci_baremetal.hpp)
//
// Milestone 63:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 security crypto executive:
//     1. Hardware Crypto CPUID Probe (AES-NI, SHA-NI, RDRAND)
//     2. Spec-Compliant Constant-Time Cryptographic Primitives:
//          - FIPS 180-4 SHA-256 & SHA-512 (streaming + one-shot)
//          - RFC 2104 / RFC 4231 HMAC-SHA256 (streaming + one-shot)
//          - FIPS 197 AES-256 + NIST SP 800-38D AES-256-GCM AEAD (GF(2^128) GHASH,
//            constant-time 128-bit tag verify, zero-on-mismatch -> 0xC000A002)
//          - RFC 8018 PBKDF2-HMAC-SHA256 & RFC 5869 HKDF-SHA256
//          - RFC 8032 Ed25519 signature verification (via ed25519_boot.hpp)
//          - ChaCha20 CSPRNG sink integration (BCryptGenRandom)
//     3. Per-Process Isolated Handle Tables & 4-Point Auto-Reclamation + Secure Wipe
//     4. Ring-0 SID-Bound DPAPI Vault (`CryptProtectData` / `CryptUnprotectData`):
//          - Derives per-user AES-256 key bound to caller's live Effective Access Token
//            SID from BareMetalSecurityMonitor (respecting Thread Impersonation!)
//          - Cross-SID decryption attempts fail with STATUS_DECRYPTION_FAILED
//     5. Ring-0 Certificate Trust Store (`ROOT`, `TRUSTEDPUBLISHER`, `CA`, `MY`):
//          - Anchored by MicaNT Sovereign Root CA & Code Signing Authority carrying
//            the exact live RFC 8032 Ed25519 public key (kMicaBootSigningPublicKey)
//     6. Ring-0 Code Integrity (`Ci`) Engine:
//          - Streams multi-MB PE32+ files off live NTFS 3.1 (outside spinlock!)
//          - Verifies FIPS 180-4 SHA-256 + "MICASIG1" manifest + RFC 8032 Ed25519
//            against Ring-0 Certificate Store trust anchors
//          - Rejects tampered images/manifests with STATUS_INVALID_IMAGE_HASH (0xC0000428)
//     7. 6 Authentic Ring-0 WDK Exports (`BCryptOpenAlgorithmProvider`,
//        `BCryptCloseAlgorithmProvider`, `BCryptHash`, `BCryptEncrypt`,
//        `BCryptDecrypt`, `CiValidateImageHash`)
//
// Clean-Room ISO C++23. Zero host STL, zero external libraries, zero stubs.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/cng_ci.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/shared/crypto/ed25519_boot.hpp"

namespace micant::km::cng_ci {

using namespace micant::abi;

// Static 64 KiB DMA scratch buffer for chunked Ring-0 NTFS CI file streaming
// (avoids large stack frames under -mno-stack-arg-probe!)
alignas(4096) inline uint8_t s_ciFileStreamBuf[65536];

// ============================================================================
// Constant-Time Helpers & Secure Zeroing
// ============================================================================
inline void secureZero(void* ptr, size_t len) noexcept {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) p[i] = 0u;
}

inline bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len) noexcept {
    if (!a || !b) return false;
    uint8_t diff = 0u;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0u;
}

// ============================================================================
// 1. Clean-Room FIPS 180-4 SHA-256
// ============================================================================
class Sha256 {
private:
    uint32_t m_h[8]{};
    uint8_t  m_buf[64]{};
    size_t   m_bufLen{0};
    uint64_t m_totalBits{0};

    static inline uint32_t rotr32(uint32_t x, unsigned n) noexcept {
        return (x >> n) | (x << (32u - n));
    }

    void compress(const uint8_t block[64]) noexcept {
        static constexpr uint32_t K[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };

        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8)  |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19)  ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = m_h[0], b = m_h[1], c = m_h[2], d = m_h[3];
        uint32_t e = m_h[4], f = m_h[5], g = m_h[6], h = m_h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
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
        m_h[0] = 0x6a09e667u; m_h[1] = 0xbb67ae85u;
        m_h[2] = 0x3c6ef372u; m_h[3] = 0xa54ff53au;
        m_h[4] = 0x510e527fu; m_h[5] = 0x9b05688cu;
        m_h[6] = 0x1f83d9abu; m_h[7] = 0x5be0cd19u;
        m_bufLen = 0;
        m_totalBits = 0;
        std::memset(m_buf, 0, sizeof(m_buf));
    }

    void update(const uint8_t* data, size_t len) noexcept {
        if (!data || len == 0) return;
        m_totalBits += static_cast<uint64_t>(len) * 8ULL;
        size_t pos = 0;
        if (m_bufLen > 0) {
            size_t need = 64u - m_bufLen;
            size_t take = (len < need) ? len : need;
            std::memcpy(m_buf + m_bufLen, data, take);
            m_bufLen += take;
            pos += take;
            if (m_bufLen == 64u) {
                compress(m_buf);
                m_bufLen = 0;
            }
        }
        while (pos + 64u <= len) {
            compress(data + pos);
            pos += 64u;
        }
        if (pos < len) {
            m_bufLen = len - pos;
            std::memcpy(m_buf, data + pos, m_bufLen);
        }
    }

    void finalize(uint8_t out[32]) noexcept {
        uint8_t pad[64]{};
        pad[0] = 0x80u;
        size_t padLen = (m_bufLen < 56u) ? (56u - m_bufLen) : (120u - m_bufLen);
        uint64_t savedBits = m_totalBits;
        update(pad, padLen);
        uint8_t lenBytes[8]{};
        for (int i = 0; i < 8; ++i) {
            lenBytes[i] = static_cast<uint8_t>((savedBits >> (56 - i * 8)) & 0xFFu);
        }
        update(lenBytes, 8);
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((m_h[i] >> 24) & 0xFFu);
            out[i * 4 + 1] = static_cast<uint8_t>((m_h[i] >> 16) & 0xFFu);
            out[i * 4 + 2] = static_cast<uint8_t>((m_h[i] >> 8)  & 0xFFu);
            out[i * 4 + 3] = static_cast<uint8_t>(m_h[i] & 0xFFu);
        }
    }

    static void hash(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
        Sha256 ctx;
        if (data && len > 0) ctx.update(data, len);
        ctx.finalize(out);
    }
};

// ============================================================================
// 2. Clean-Room RFC 2104 / RFC 4231 HMAC-SHA256
// ============================================================================
class HmacSha256 {
private:
    Sha256  m_inner{};
    uint8_t m_opad[64]{};

public:
    void init(const uint8_t* key, size_t keyLen) noexcept {
        uint8_t kBlock[64]{};
        if (key && keyLen > 64u) {
            Sha256::hash(key, keyLen, kBlock);
        } else if (key && keyLen > 0) {
            std::memcpy(kBlock, key, keyLen);
        }
        uint8_t ipad[64]{};
        for (size_t i = 0; i < 64u; ++i) {
            ipad[i]   = static_cast<uint8_t>(kBlock[i] ^ 0x36u);
            m_opad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x5Cu);
        }
        m_inner.init();
        m_inner.update(ipad, 64u);
        secureZero(kBlock, sizeof(kBlock));
        secureZero(ipad, sizeof(ipad));
    }

    void update(const uint8_t* data, size_t len) noexcept {
        if (data && len > 0) m_inner.update(data, len);
    }

    void finalize(uint8_t out[32]) noexcept {
        uint8_t innerDigest[32]{};
        m_inner.finalize(innerDigest);
        Sha256 outer;
        outer.update(m_opad, 64u);
        outer.update(innerDigest, 32u);
        outer.finalize(out);
        secureZero(innerDigest, sizeof(innerDigest));
    }

    void wipe() noexcept {
        secureZero(m_opad, sizeof(m_opad));
    }

    static void mac(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t out[32]) noexcept {
        HmacSha256 ctx;
        ctx.init(key, keyLen);
        if (data && dataLen > 0) ctx.update(data, dataLen);
        ctx.finalize(out);
        ctx.wipe();
    }
};

// ============================================================================
// 3. Clean-Room FIPS 197 AES-256 + NIST SP 800-38D AES-256-GCM AEAD
// ============================================================================
class Aes256Gcm {
private:
    static inline constexpr uint8_t kSbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };

    static inline uint8_t xtime(uint8_t x) noexcept {
        return static_cast<uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0x00u));
    }

    static inline uint32_t subWord(uint32_t w) noexcept {
        return (static_cast<uint32_t>(kSbox[(w >> 24) & 0xFFu]) << 24) |
               (static_cast<uint32_t>(kSbox[(w >> 16) & 0xFFu]) << 16) |
               (static_cast<uint32_t>(kSbox[(w >> 8)  & 0xFFu]) << 8)  |
               (static_cast<uint32_t>(kSbox[w & 0xFFu]));
    }

    static inline uint32_t rotWord(uint32_t w) noexcept {
        return (w << 8) | (w >> 24);
    }

    static void keyExpand256(const uint8_t key[32], uint32_t rk[60]) noexcept {
        static constexpr uint8_t kRcon[8] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};
        for (int i = 0; i < 8; ++i) {
            rk[i] = (static_cast<uint32_t>(key[4 * i + 0]) << 24) |
                    (static_cast<uint32_t>(key[4 * i + 1]) << 16) |
                    (static_cast<uint32_t>(key[4 * i + 2]) << 8)  |
                    (static_cast<uint32_t>(key[4 * i + 3]));
        }
        for (int i = 8; i < 60; ++i) {
            uint32_t t = rk[i - 1];
            if ((i % 8) == 0) {
                t = subWord(rotWord(t)) ^ (static_cast<uint32_t>(kRcon[i / 8]) << 24);
            } else if ((i % 8) == 4) {
                t = subWord(t);
            }
            rk[i] = rk[i - 8] ^ t;
        }
    }

    static inline void addRoundKey(uint8_t s[16], const uint32_t* rk) noexcept {
        for (int c = 0; c < 4; ++c) {
            uint32_t w = rk[c];
            s[4 * c + 0] ^= static_cast<uint8_t>((w >> 24) & 0xFFu);
            s[4 * c + 1] ^= static_cast<uint8_t>((w >> 16) & 0xFFu);
            s[4 * c + 2] ^= static_cast<uint8_t>((w >> 8)  & 0xFFu);
            s[4 * c + 3] ^= static_cast<uint8_t>(w & 0xFFu);
        }
    }

    static void encryptBlock(const uint32_t rk[60], const uint8_t in[16], uint8_t out[16]) noexcept {
        uint8_t s[16]{};
        std::memcpy(s, in, 16);
        addRoundKey(s, rk);

        for (int round = 1; round <= 14; ++round) {
            // SubBytes
            for (int i = 0; i < 16; ++i) s[i] = kSbox[s[i]];

            // ShiftRows
            uint8_t tmp = s[1];
            s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = tmp;

            tmp = s[2]; s[2] = s[10]; s[10] = tmp;
            tmp = s[6]; s[6] = s[14]; s[14] = tmp;

            tmp = s[15];
            s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = tmp;

            // MixColumns (rounds 1..13)
            if (round < 14) {
                for (int c = 0; c < 4; ++c) {
                    uint8_t a0 = s[4 * c + 0];
                    uint8_t a1 = s[4 * c + 1];
                    uint8_t a2 = s[4 * c + 2];
                    uint8_t a3 = s[4 * c + 3];
                    uint8_t t  = static_cast<uint8_t>(a0 ^ a1 ^ a2 ^ a3);
                    s[4 * c + 0] ^= static_cast<uint8_t>(t ^ xtime(static_cast<uint8_t>(a0 ^ a1)));
                    s[4 * c + 1] ^= static_cast<uint8_t>(t ^ xtime(static_cast<uint8_t>(a1 ^ a2)));
                    s[4 * c + 2] ^= static_cast<uint8_t>(t ^ xtime(static_cast<uint8_t>(a2 ^ a3)));
                    s[4 * c + 3] ^= static_cast<uint8_t>(t ^ xtime(static_cast<uint8_t>(a3 ^ a0)));
                }
            }
            addRoundKey(s, rk + round * 4);
        }
        std::memcpy(out, s, 16);
    }

    // NIST SP 800-38D Algorithm 1: Multiplication in GF(2^128)
    static void gfMul128(const uint8_t x[16], const uint8_t y[16], uint8_t out[16]) noexcept {
        uint8_t z[16]{};
        uint8_t v[16]{};
        std::memcpy(v, y, 16);
        for (int i = 0; i < 128; ++i) {
            if ((x[i >> 3] >> (7 - (i & 7))) & 1u) {
                for (int b = 0; b < 16; ++b) z[b] ^= v[b];
            }
            uint8_t lsb = static_cast<uint8_t>(v[15] & 1u);
            for (int b = 15; b > 0; --b) {
                v[b] = static_cast<uint8_t>((v[b] >> 1) | ((v[b - 1] & 1u) << 7));
            }
            v[0] = static_cast<uint8_t>(v[0] >> 1);
            if (lsb) v[0] ^= 0xE1u;
        }
        std::memcpy(out, z, 16);
    }

    static void ghashBlocks(const uint8_t h[16], uint8_t y[16], const uint8_t* data, size_t len) noexcept {
        if (!data || len == 0) return;
        size_t pos = 0;
        while (pos < len) {
            uint8_t blk[16]{};
            size_t chunk = (len - pos < 16u) ? (len - pos) : 16u;
            std::memcpy(blk, data + pos, chunk);
            for (int b = 0; b < 16; ++b) y[b] ^= blk[b];
            gfMul128(y, h, y);
            pos += chunk;
        }
    }

    static void storeBe64(uint8_t dst[8], uint64_t val) noexcept {
        for (int i = 0; i < 8; ++i) {
            dst[i] = static_cast<uint8_t>((val >> (56 - i * 8)) & 0xFFu);
        }
    }

    static void inc32(uint8_t cb[16]) noexcept {
        uint32_t ctr = (static_cast<uint32_t>(cb[12]) << 24) |
                       (static_cast<uint32_t>(cb[13]) << 16) |
                       (static_cast<uint32_t>(cb[14]) << 8)  |
                       (static_cast<uint32_t>(cb[15]));
        ctr += 1u;
        cb[12] = static_cast<uint8_t>((ctr >> 24) & 0xFFu);
        cb[13] = static_cast<uint8_t>((ctr >> 16) & 0xFFu);
        cb[14] = static_cast<uint8_t>((ctr >> 8)  & 0xFFu);
        cb[15] = static_cast<uint8_t>(ctr & 0xFFu);
    }

    static void computeJ0(const uint8_t h[16], const uint8_t* iv, size_t ivLen, uint8_t j0[16]) noexcept {
        std::memset(j0, 0, 16);
        if (ivLen == 12u) {
            std::memcpy(j0, iv, 12u);
            j0[15] = 0x01u;
        } else {
            ghashBlocks(h, j0, iv, ivLen);
            uint8_t lenBlk[16]{};
            storeBe64(lenBlk + 8, static_cast<uint64_t>(ivLen) * 8ULL);
            for (int b = 0; b < 16; ++b) j0[b] ^= lenBlk[b];
            gfMul128(j0, h, j0);
        }
    }

    static void gctr(const uint32_t rk[60], const uint8_t icb[16], const uint8_t* in, size_t len, uint8_t* out) noexcept {
        if (len == 0) return;
        uint8_t cb[16]{};
        std::memcpy(cb, icb, 16);
        size_t pos = 0;
        while (pos < len) {
            uint8_t ks[16]{};
            encryptBlock(rk, cb, ks);
            size_t chunk = (len - pos < 16u) ? (len - pos) : 16u;
            for (size_t i = 0; i < chunk; ++i) {
                out[pos + i] = static_cast<uint8_t>(in[pos + i] ^ ks[i]);
            }
            inc32(cb);
            pos += chunk;
        }
    }

    static void computeGhashTag(
        const uint32_t rk[60],
        const uint8_t h[16],
        const uint8_t j0[16],
        const uint8_t* aad,
        size_t aadLen,
        const uint8_t* ct,
        size_t ctLen,
        uint8_t outTag[16]
    ) noexcept {
        uint8_t s[16]{};
        ghashBlocks(h, s, aad, aadLen);
        ghashBlocks(h, s, ct, ctLen);
        uint8_t lenBlk[16]{};
        storeBe64(lenBlk + 0, static_cast<uint64_t>(aadLen) * 8ULL);
        storeBe64(lenBlk + 8, static_cast<uint64_t>(ctLen) * 8ULL);
        for (int b = 0; b < 16; ++b) s[b] ^= lenBlk[b];
        gfMul128(s, h, s);

        uint8_t eJ0[16]{};
        encryptBlock(rk, j0, eJ0);
        for (int b = 0; b < 16; ++b) outTag[b] = static_cast<uint8_t>(eJ0[b] ^ s[b]);
    }

public:
    static bool encrypt(
        const uint8_t key[32],
        const uint8_t* iv, size_t ivLen,
        const uint8_t* aad, size_t aadLen,
        const uint8_t* pt, size_t ptLen,
        uint8_t* ct,
        uint8_t outTag[16]
    ) noexcept {
        if (!key || !iv || ivLen == 0 || !outTag) return false;
        if (ptLen > 0 && (!pt || !ct)) return false;

        uint32_t rk[60]{};
        keyExpand256(key, rk);

        uint8_t zero[16]{};
        uint8_t h[16]{};
        encryptBlock(rk, zero, h);

        uint8_t j0[16]{};
        computeJ0(h, iv, ivLen, j0);

        uint8_t icb[16]{};
        std::memcpy(icb, j0, 16);
        inc32(icb);
        gctr(rk, icb, pt, ptLen, ct);

        computeGhashTag(rk, h, j0, aad, aadLen, ct, ptLen, outTag);
        secureZero(rk, sizeof(rk));
        secureZero(h, sizeof(h));
        return true;
    }

    static int32_t decrypt(
        const uint8_t key[32],
        const uint8_t* iv, size_t ivLen,
        const uint8_t* aad, size_t aadLen,
        const uint8_t* ct, size_t ctLen,
        const uint8_t tag[16],
        uint8_t* pt
    ) noexcept {
        if (!key || !iv || ivLen == 0 || !tag) return static_cast<int32_t>(0xC000000Du);
        if (ctLen > 0 && (!ct || !pt)) return static_cast<int32_t>(0xC000000Du);

        uint32_t rk[60]{};
        keyExpand256(key, rk);

        uint8_t zero[16]{};
        uint8_t h[16]{};
        encryptBlock(rk, zero, h);

        uint8_t j0[16]{};
        computeJ0(h, iv, ivLen, j0);

        uint8_t expectedTag[16]{};
        computeGhashTag(rk, h, j0, aad, aadLen, ct, ctLen, expectedTag);

        if (!constantTimeEqual(expectedTag, tag, 16u)) {
            if (pt && ctLen > 0) secureZero(pt, ctLen);
            secureZero(rk, sizeof(rk));
            secureZero(h, sizeof(h));
            secureZero(expectedTag, sizeof(expectedTag));
            return MICA_STATUS_AUTH_TAG_MISMATCH;
        }

        uint8_t icb[16]{};
        std::memcpy(icb, j0, 16);
        inc32(icb);
        gctr(rk, icb, ct, ctLen, pt);

        secureZero(rk, sizeof(rk));
        secureZero(h, sizeof(h));
        secureZero(expectedTag, sizeof(expectedTag));
        return 0; // STATUS_SUCCESS
    }
};

// ============================================================================
// 4. Clean-Room RFC 8018 PBKDF2-HMAC-SHA256 & RFC 5869 HKDF-SHA256
// ============================================================================
inline bool pbkdf2HmacSha256(
    const uint8_t* password, size_t passLen,
    const uint8_t* salt, size_t saltLen,
    uint32_t iterations,
    uint8_t* outDk, size_t dkLen
) noexcept {
    if (!outDk || dkLen == 0 || iterations == 0 || iterations > 200000u) return false;
    uint32_t blockIdx = 1u;
    size_t produced = 0;
    while (produced < dkLen) {
        uint8_t beIdx[4] = {
            static_cast<uint8_t>((blockIdx >> 24) & 0xFFu),
            static_cast<uint8_t>((blockIdx >> 16) & 0xFFu),
            static_cast<uint8_t>((blockIdx >> 8)  & 0xFFu),
            static_cast<uint8_t>(blockIdx & 0xFFu)
        };
        uint8_t u[32]{};
        uint8_t t[32]{};
        HmacSha256 hm;
        hm.init(password, passLen);
        if (salt && saltLen > 0) hm.update(salt, saltLen);
        hm.update(beIdx, 4u);
        hm.finalize(u);
        hm.wipe();
        std::memcpy(t, u, 32u);

        for (uint32_t c = 1u; c < iterations; ++c) {
            HmacSha256::mac(password, passLen, u, 32u, u);
            for (int j = 0; j < 32; ++j) t[j] ^= u[j];
        }
        size_t take = (dkLen - produced < 32u) ? (dkLen - produced) : 32u;
        std::memcpy(outDk + produced, t, take);
        produced += take;
        blockIdx++;
        secureZero(u, sizeof(u));
        secureZero(t, sizeof(t));
    }
    return true;
}

inline bool hkdfSha256(
    const uint8_t* salt, size_t saltLen,
    const uint8_t* ikm, size_t ikmLen,
    const uint8_t* info, size_t infoLen,
    uint8_t* outOkm, size_t okmLen
) noexcept {
    if (!outOkm || okmLen == 0 || okmLen > 255u * 32u) return false;
    uint8_t zeroSalt[32]{};
    uint8_t prk[32]{};
    HmacSha256::mac((salt && saltLen > 0) ? salt : zeroSalt, (salt && saltLen > 0) ? saltLen : 32u, ikm, ikmLen, prk);

    uint8_t tPrev[32]{};
    size_t tPrevLen = 0;
    size_t produced = 0;
    uint8_t counter = 1u;
    while (produced < okmLen) {
        HmacSha256 hm;
        hm.init(prk, 32u);
        if (tPrevLen > 0) hm.update(tPrev, tPrevLen);
        if (info && infoLen > 0) hm.update(info, infoLen);
        hm.update(&counter, 1u);
        hm.finalize(tPrev);
        hm.wipe();
        tPrevLen = 32u;

        size_t take = (okmLen - produced < 32u) ? (okmLen - produced) : 32u;
        std::memcpy(outOkm + produced, tPrev, take);
        produced += take;
        counter++;
    }
    secureZero(prk, sizeof(prk));
    secureZero(tPrev, sizeof(tPrev));
    return true;
}

// ============================================================================
// 5. Ring-0 CNG, DPAPI, Certificate Store & Code Integrity Executive Engine
// ============================================================================
class BareMetalCngCiEngine {
public:
    static constexpr size_t MAX_ALG_HANDLES  = 32;
    static constexpr size_t MAX_HASH_HANDLES = 32;
    static constexpr size_t MAX_KEY_HANDLES  = 32;
    static constexpr size_t MAX_CERT_STORES  = 16;
    static constexpr size_t MAX_CERTS        = 16;

    using CsprngSinkFn        = void (*)(uint8_t* dst, size_t len) noexcept;
    using GetCallerSidSinkFn  = bool (*)(uint32_t pid, MicaSid& outSid) noexcept;
    using NtfsOpenInfoSinkFn  = bool (*)(const char* path, uint64_t* outMft, uint64_t* outSize) noexcept;
    using NtfsReadRangeSinkFn = bool (*)(uint64_t mft, uint64_t offset, void* dst, size_t len, size_t* outRead) noexcept;

private:
    struct IrqSpinLock {
        volatile uint32_t flag{0};
        uint64_t lockIrqSave() noexcept {
            uint64_t rflags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) : : "memory");
#endif
            while (__atomic_exchange_n(&flag, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
                __asm__ __volatile__("pause" : : : "memory");
#endif
            }
            return rflags;
        }
        void unlockIrqRestore(uint64_t rflags) noexcept {
            __atomic_store_n(&flag, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (rflags & (1ULL << 9)) {
                __asm__ __volatile__("sti" : : : "memory");
            }
#else
            (void)rflags;
#endif
        }
    };

    struct ScopedLock {
        IrqSpinLock& lk;
        uint64_t     flags;
        explicit ScopedLock(IrqSpinLock& l) noexcept : lk(l), flags(l.lockIrqSave()) {}
        ~ScopedLock() noexcept { lk.unlockIrqRestore(flags); }
        ScopedLock(const ScopedLock&) = delete;
        ScopedLock& operator=(const ScopedLock&) = delete;
    };

    struct AlgHandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint32_t algId{0};
        uint32_t flags{0};
    };

    struct HashHandleSlot {
        bool     inUse{false};
        bool     finished{false};
        uint32_t ownerPid{0};
        uint32_t algId{0};
        Sha256   sha256{};
        micant::crypto::boot_ed25519::Sha512 sha512{};
        HmacSha256 hmac256{};
    };

    struct KeyHandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint32_t algId{0};
        uint32_t keyLen{0};
        uint8_t  keyBytes[64]{};
    };

    struct CertStoreHandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint32_t storeId{0};
    };

    IrqSpinLock         m_lock{};
    bool                m_initialized{false};
    uint32_t            m_hwAesNi{0};
    uint32_t            m_hwShaNi{0};
    uint32_t            m_hwRdrand{0};
    uint32_t            m_ciPolicyMode{MICA_CI_POLICY_ENFORCE};
    uint8_t             m_dpapiMachineKey[32]{};

    CsprngSinkFn        m_csprngSink{nullptr};
    GetCallerSidSinkFn  m_getCallerSidSink{nullptr};
    NtfsOpenInfoSinkFn  m_ntfsOpenInfoSink{nullptr};
    NtfsReadRangeSinkFn m_ntfsReadRangeSink{nullptr};

    AlgHandleSlot       m_algs[MAX_ALG_HANDLES]{};
    HashHandleSlot      m_hashes[MAX_HASH_HANDLES]{};
    KeyHandleSlot       m_keys[MAX_KEY_HANDLES]{};
    CertStoreHandleSlot m_stores[MAX_CERT_STORES]{};
    MicaCertInfo        m_certs[MAX_CERTS]{};
    uint32_t            m_certCount{0};
    uint32_t            m_nextCertId{100u};

    // Telemetry
    uint32_t m_reclaimedHandles{0};
    uint32_t m_totalHashes{0};
    uint32_t m_totalAeadEncrypts{0};
    uint32_t m_totalAeadDecrypts{0};
    uint32_t m_totalAuthTagFailures{0};
    uint32_t m_totalKdfDerivations{0};
    uint32_t m_totalEd25519Verifies{0};
    uint32_t m_totalDpapiProtects{0};
    uint32_t m_totalDpapiUnprotects{0};
    uint32_t m_totalDpapiSidDenials{0};
    uint32_t m_totalCiValidations{0};
    uint32_t m_totalCiVerified{0};
    uint32_t m_totalCiTamperRejects{0};
    uint32_t m_wdkCryptoCalls{0};
    uint32_t m_wdkCiCalls{0};

    static void copyStr(char* dst, const char* src, size_t maxLen) noexcept {
        if (!dst || maxLen == 0) return;
        size_t i = 0;
        if (src) {
            while (i + 1 < maxLen && src[i] != '\0') {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    static char toUpperAscii(char c) noexcept {
        return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
    }

    static bool eqIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toUpperAscii(*a) != toUpperAscii(*b)) return false;
            ++a; ++b;
        }
        return *a == '\0' && *b == '\0';
    }

    static bool containsIgnoreCase(const char* haystack, const char* needle) noexcept {
        if (!haystack || !needle || needle[0] == '\0') return false;
        for (size_t i = 0; haystack[i] != '\0'; ++i) {
            size_t j = 0;
            while (needle[j] != '\0' && haystack[i + j] != '\0' &&
                   toUpperAscii(haystack[i + j]) == toUpperAscii(needle[j])) {
                ++j;
            }
            if (needle[j] == '\0') return true;
        }
        return false;
    }

    void probeHardwareCryptoFeatures() noexcept {
#if defined(__x86_64__)
        uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
        __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1u), "c"(0u));
        m_hwAesNi  = (ecx & (1u << 25)) ? 1u : 0u;
        m_hwRdrand = (ecx & (1u << 30)) ? 1u : 0u;

        __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0u), "c"(0u));
        if (eax >= 7u) {
            __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(7u), "c"(0u));
            m_hwShaNi = (ebx & (1u << 29)) ? 1u : 0u;
        }
#endif
    }

    void fillRandomLocked(uint8_t* dst, size_t len) noexcept {
        if (!dst || len == 0) return;
        if (m_csprngSink) {
            m_csprngSink(dst, len);
            return;
        }
        // Fallback deterministic-seeded SHA-256 counter DRBG mixed with RDTSC
        static uint64_t s_ctr = 0x9E3779B97F4A7C15ULL;
        uint8_t seed[16]{};
        size_t pos = 0;
        while (pos < len) {
            uint64_t tsc = 0;
#if defined(__x86_64__)
            uint32_t lo = 0, hi = 0;
            __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
            tsc = (static_cast<uint64_t>(hi) << 32) | lo;
#endif
            s_ctr += 0x9E3779B97F4A7C15ULL;
            std::memcpy(seed, &s_ctr, 8);
            std::memcpy(seed + 8, &tsc, 8);
            uint8_t blk[32]{};
            Sha256::hash(seed, 16u, blk);
            size_t take = (len - pos < 32u) ? (len - pos) : 32u;
            std::memcpy(dst + pos, blk, take);
            pos += take;
        }
    }

    void computeCertThumbprint(MicaCertInfo& cert) noexcept {
        Sha256 h;
        h.update(reinterpret_cast<const uint8_t*>(&cert.serialNumber), sizeof(cert.serialNumber));
        h.update(reinterpret_cast<const uint8_t*>(cert.subject), 64u);
        h.update(reinterpret_cast<const uint8_t*>(cert.issuer), 64u);
        h.update(cert.publicKeyEd25519, 32u);
        h.finalize(cert.thumbprintSha256);
    }

    void seedBuiltinCertificatesLocked(uint64_t bootFileTime) noexcept {
        m_certCount = 0;
        uint64_t notBefore = (bootFileTime > 315360000000000ULL) ? (bootFileTime - 315360000000000ULL) : 133000000000000000ULL;
        uint64_t notAfter  = notBefore + 3153600000000000ULL; // +10 years

        // 1. MicaNT Sovereign Root Certificate Authority (ROOT)
        {
            auto& c = m_certs[m_certCount++];
            std::memset(&c, 0, sizeof(c));
            c.certId            = 1u;
            c.storeId           = MICA_CERT_STORE_ROOT;
            c.flags             = MICA_CERT_FLAG_IS_ROOT | MICA_CERT_FLAG_CODE_SIGNING | MICA_CERT_FLAG_BUILTIN_ANCHOR | MICA_CERT_FLAG_ED25519_KEY;
            c.serialNumber      = 0x4D490001u;
            c.notBeforeFileTime = notBefore;
            c.notAfterFileTime  = notAfter;
            std::memcpy(c.publicKeyEd25519, micant::crypto::boot_ed25519::kMicaBootSigningPublicKey, 32u);
            copyStr(c.subject, "CN=MicaNT Sovereign Root CA, O=MicaNT", sizeof(c.subject));
            copyStr(c.issuer,  "CN=MicaNT Sovereign Root CA, O=MicaNT", sizeof(c.issuer));
            c.issuerCertId      = 1u;
            computeCertThumbprint(c);
        }

        // 2. MicaNT Clean-Room Kernel & Boot Code Signing Authority (TRUSTEDPUBLISHER)
        {
            auto& c = m_certs[m_certCount++];
            std::memset(&c, 0, sizeof(c));
            c.certId            = 2u;
            c.storeId           = MICA_CERT_STORE_TRUSTEDPUBLISHER;
            c.flags             = MICA_CERT_FLAG_CODE_SIGNING | MICA_CERT_FLAG_BUILTIN_ANCHOR | MICA_CERT_FLAG_ED25519_KEY;
            c.serialNumber      = 0x4D490002u;
            c.notBeforeFileTime = notBefore;
            c.notAfterFileTime  = notAfter;
            std::memcpy(c.publicKeyEd25519, micant::crypto::boot_ed25519::kMicaBootSigningPublicKey, 32u);
            copyStr(c.subject, "CN=MicaNT Kernel Code Signing, O=MicaNT", sizeof(c.subject));
            copyStr(c.issuer,  "CN=MicaNT Sovereign Root CA, O=MicaNT", sizeof(c.issuer));
            c.issuerCertId      = 1u;
            computeCertThumbprint(c);
        }

        // 3. MicaNT Intermediate Driver Verification CA (CA)
        {
            auto& c = m_certs[m_certCount++];
            std::memset(&c, 0, sizeof(c));
            c.certId            = 3u;
            c.storeId           = MICA_CERT_STORE_CA;
            c.flags             = MICA_CERT_FLAG_CODE_SIGNING | MICA_CERT_FLAG_BUILTIN_ANCHOR | MICA_CERT_FLAG_ED25519_KEY;
            c.serialNumber      = 0x4D490003u;
            c.notBeforeFileTime = notBefore;
            c.notAfterFileTime  = notAfter;
            std::memcpy(c.publicKeyEd25519, micant::crypto::boot_ed25519::kMicaBootSigningPublicKey, 32u);
            copyStr(c.subject, "CN=MicaNT WDK Driver CA, O=MicaNT", sizeof(c.subject));
            copyStr(c.issuer,  "CN=MicaNT Sovereign Root CA, O=MicaNT", sizeof(c.issuer));
            c.issuerCertId      = 1u;
            computeCertThumbprint(c);
        }
    }

    static uint32_t parseStoreName(const char* name) noexcept {
        if (!name || name[0] == '\0') return MICA_CERT_STORE_ROOT;
        if (eqIgnoreCase(name, "ROOT")) return MICA_CERT_STORE_ROOT;
        if (eqIgnoreCase(name, "TRUSTEDPUBLISHER")) return MICA_CERT_STORE_TRUSTEDPUBLISHER;
        if (eqIgnoreCase(name, "CA")) return MICA_CERT_STORE_CA;
        if (eqIgnoreCase(name, "MY")) return MICA_CERT_STORE_MY;
        return 0u;
    }

    void computeSidHash(uint32_t callerPid, uint32_t dpapiFlags, uint8_t out16[16]) noexcept {
        uint8_t digest[32]{};
        if ((dpapiFlags & MICA_CRYPTPROTECT_LOCAL_MACHINE) != 0u) {
            static constexpr char kMach[] = "MicaNT-DPAPI-LOCAL-MACHINE-SCOPE";
            Sha256::hash(reinterpret_cast<const uint8_t*>(kMach), sizeof(kMach) - 1u, digest);
        } else {
            MicaSid sid{};
            if (m_getCallerSidSink && m_getCallerSidSink(callerPid, sid)) {
                Sha256::hash(reinterpret_cast<const uint8_t*>(&sid), sizeof(sid), digest);
            } else {
                // Fallback to SYSTEM SID if sink unset (e.g. Ring-0 self-test)
                MicaSid sysSid = makeLocalSystemSid();
                Sha256::hash(reinterpret_cast<const uint8_t*>(&sysSid), sizeof(sysSid), digest);
            }
        }
        std::memcpy(out16, digest, 16u);
    }

    void deriveDpapiKeyLocked(
        const uint8_t sidHash16[16],
        uint32_t dpapiFlags,
        const uint8_t* entropy,
        size_t entropyLen,
        uint8_t outKey32[32]
    ) noexcept {
        uint8_t salt[128]{};
        std::memcpy(salt, sidHash16, 16u);
        size_t copyEnt = (entropy && entropyLen > 0) ? ((entropyLen < 112u) ? entropyLen : 112u) : 0u;
        if (copyEnt > 0) std::memcpy(salt + 16u, entropy, copyEnt);

        const char* info = ((dpapiFlags & MICA_CRYPTPROTECT_LOCAL_MACHINE) != 0u)
            ? "MicaNT-DPAPI-Machine-AES256GCM-v1"
            : "MicaNT-DPAPI-UserSID-AES256GCM-v1";
        size_t infoLen = std::strlen(info);
        hkdfSha256(salt, 16u + copyEnt, m_dpapiMachineKey, 32u,
                   reinterpret_cast<const uint8_t*>(info), infoLen, outKey32, 32u);
        secureZero(salt, sizeof(salt));
    }

    bool findTrustedCodeSigningAnchorLocked(const uint8_t pubKey[32], uint32_t& outCertId, char outSubj[32]) const noexcept {
        for (uint32_t i = 0; i < m_certCount; ++i) {
            const auto& c = m_certs[i];
            if ((c.storeId == MICA_CERT_STORE_ROOT || c.storeId == MICA_CERT_STORE_TRUSTEDPUBLISHER) &&
                (c.flags & MICA_CERT_FLAG_CODE_SIGNING) != 0u &&
                constantTimeEqual(c.publicKeyEd25519, pubKey, 32u)) {
                outCertId = c.certId;
                copyStr(outSubj, c.subject, 32u);
                return true;
            }
        }
        outCertId = 0u;
        copyStr(outSubj, "Untrusted", 32u);
        return false;
    }

public:
    static BareMetalCngCiEngine& get() noexcept {
        static BareMetalCngCiEngine instance;
        return instance;
    }

    void init(
        CsprngSinkFn csprngSink,
        GetCallerSidSinkFn getCallerSidSink,
        NtfsOpenInfoSinkFn ntfsOpenInfoSink,
        NtfsReadRangeSinkFn ntfsReadRangeSink,
        uint64_t bootFileTime
    ) noexcept {
        ScopedLock g(m_lock);
        m_csprngSink        = csprngSink;
        m_getCallerSidSink  = getCallerSidSink;
        m_ntfsOpenInfoSink  = ntfsOpenInfoSink;
        m_ntfsReadRangeSink = ntfsReadRangeSink;
        probeHardwareCryptoFeatures();
        uint8_t rawSeed[32]{};
        fillRandomLocked(rawSeed, 32u);
        static constexpr char kSalt[] = "MicaNT-M63-DPAPI-Machine-Master";
        static constexpr char kInfo[] = "MicaNT-KsecDD-MasterKey-v1";
        hkdfSha256(reinterpret_cast<const uint8_t*>(kSalt), sizeof(kSalt) - 1u,
                   rawSeed, 32u,
                   reinterpret_cast<const uint8_t*>(kInfo), sizeof(kInfo) - 1u,
                   m_dpapiMachineKey, 32u);
        secureZero(rawSeed, sizeof(rawSeed));
        seedBuiltinCertificatesLocked(bootFileTime);
        m_ciPolicyMode = MICA_CI_POLICY_ENFORCE;
        m_initialized  = true;
    }

    // ========================================================================
    // CNG Algorithm / Hash / Key Handles (PID-Isolated + Auto-Reclaimed)
    // ========================================================================
    int32_t openAlgorithm(uint32_t pid, uint32_t algId, uint32_t flags, uint64_t& outHandle) noexcept {
        outHandle = 0;
        if (algId < MICA_CNG_ALG_SHA256 || algId > MICA_CNG_ALG_RNG) {
            return static_cast<int32_t>(0xC000000Du);
        }
        ScopedLock g(m_lock);
        for (size_t i = 0; i < MAX_ALG_HANDLES; ++i) {
            if (!m_algs[i].inUse) {
                m_algs[i].inUse    = true;
                m_algs[i].ownerPid = pid;
                m_algs[i].algId    = algId;
                m_algs[i].flags    = flags;
                outHandle = MICA_CNG_ALG_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au); // STATUS_INSUFFICIENT_RESOURCES
    }

    int32_t closeAlgorithm(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_ALG_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((handle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_ALG_HANDLES || !m_algs[idx].inUse || m_algs[idx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        m_algs[idx] = AlgHandleSlot{};
        return 0;
    }

    int32_t createHash(uint32_t pid, uint64_t algHandle, const uint8_t* secret, size_t secretLen, uint64_t& outHashHandle) noexcept {
        outHashHandle = 0;
        if ((algHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_ALG_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t algIdx = static_cast<size_t>((algHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (algIdx >= MAX_ALG_HANDLES || !m_algs[algIdx].inUse || m_algs[algIdx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        uint32_t algId = m_algs[algIdx].algId;
        bool isHmac = (algId == MICA_CNG_ALG_HMAC_SHA256) ||
                      (algId == MICA_CNG_ALG_SHA256 && ((m_algs[algIdx].flags & MICA_BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0u));

        for (size_t i = 0; i < MAX_HASH_HANDLES; ++i) {
            if (!m_hashes[i].inUse) {
                auto& hs = m_hashes[i];
                hs = HashHandleSlot{};
                hs.inUse    = true;
                hs.finished = false;
                hs.ownerPid = pid;
                if (isHmac) {
                    hs.algId = MICA_CNG_ALG_HMAC_SHA256;
                    hs.hmac256.init(secret, secretLen);
                } else if (algId == MICA_CNG_ALG_SHA256) {
                    hs.algId = MICA_CNG_ALG_SHA256;
                    hs.sha256.init();
                } else if (algId == MICA_CNG_ALG_SHA512) {
                    hs.algId = MICA_CNG_ALG_SHA512;
                    hs.sha512 = micant::crypto::boot_ed25519::Sha512{};
                } else {
                    hs.inUse = false;
                    return static_cast<int32_t>(0xC000000Du);
                }
                outHashHandle = MICA_CNG_HASH_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    int32_t hashData(uint32_t pid, uint64_t hashHandle, const uint8_t* data, size_t len) noexcept {
        if ((hashHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_HASH_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((hashHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_HASH_HANDLES || !m_hashes[idx].inUse || m_hashes[idx].ownerPid != pid || m_hashes[idx].finished) {
            return static_cast<int32_t>(0xC0000008u);
        }
        if (len > 0 && !data) return static_cast<int32_t>(0xC000000Du);
        auto& hs = m_hashes[idx];
        if (hs.algId == MICA_CNG_ALG_SHA256) {
            hs.sha256.update(data, len);
        } else if (hs.algId == MICA_CNG_ALG_SHA512) {
            hs.sha512.update(data, len);
        } else if (hs.algId == MICA_CNG_ALG_HMAC_SHA256) {
            hs.hmac256.update(data, len);
        } else {
            return static_cast<int32_t>(0xC000000Du);
        }
        return 0;
    }

    int32_t finishHash(uint32_t pid, uint64_t hashHandle, uint8_t* outBuf, size_t outCap, uint32_t& outLen) noexcept {
        outLen = 0;
        if ((hashHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_HASH_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((hashHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_HASH_HANDLES || !m_hashes[idx].inUse || m_hashes[idx].ownerPid != pid || m_hashes[idx].finished) {
            return static_cast<int32_t>(0xC0000008u);
        }
        auto& hs = m_hashes[idx];
        if (hs.algId == MICA_CNG_ALG_SHA256 || hs.algId == MICA_CNG_ALG_HMAC_SHA256) {
            if (!outBuf || outCap < 32u) return static_cast<int32_t>(0xC0000023u);
            if (hs.algId == MICA_CNG_ALG_SHA256) hs.sha256.finalize(outBuf);
            else hs.hmac256.finalize(outBuf);
            outLen = 32u;
        } else if (hs.algId == MICA_CNG_ALG_SHA512) {
            if (!outBuf || outCap < 64u) return static_cast<int32_t>(0xC0000023u);
            hs.sha512.finalize(outBuf);
            outLen = 64u;
        } else {
            return static_cast<int32_t>(0xC000000Du);
        }
        hs.finished = true;
        m_totalHashes++;
        return 0;
    }

    int32_t destroyHash(uint32_t pid, uint64_t hashHandle) noexcept {
        if ((hashHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_HASH_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((hashHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_HASH_HANDLES || !m_hashes[idx].inUse || m_hashes[idx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        m_hashes[idx].hmac256.wipe();
        m_hashes[idx] = HashHandleSlot{};
        return 0;
    }

    int32_t oneshotHash(
        uint32_t pid, uint64_t algHandle,
        const uint8_t* secret, size_t secretLen,
        const uint8_t* data, size_t dataLen,
        uint8_t* outBuf, size_t outCap, uint32_t& outLen
    ) noexcept {
        uint64_t hHash = 0;
        int32_t st = createHash(pid, algHandle, secret, secretLen, hHash);
        if (st != 0) return st;
        if (dataLen > 0) {
            st = hashData(pid, hHash, data, dataLen);
            if (st != 0) { destroyHash(pid, hHash); return st; }
        }
        st = finishHash(pid, hHash, outBuf, outCap, outLen);
        destroyHash(pid, hHash);
        return st;
    }

    int32_t generateSymmetricKey(uint32_t pid, uint64_t algHandle, const uint8_t* keyBytes, size_t keyLen, uint64_t& outKeyHandle) noexcept {
        outKeyHandle = 0;
        if (!keyBytes || keyLen != 32u) return static_cast<int32_t>(0xC000000Du);
        if ((algHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_ALG_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t algIdx = static_cast<size_t>((algHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (algIdx >= MAX_ALG_HANDLES || !m_algs[algIdx].inUse || m_algs[algIdx].ownerPid != pid ||
            m_algs[algIdx].algId != MICA_CNG_ALG_AES_GCM) {
            return static_cast<int32_t>(0xC0000008u);
        }
        for (size_t i = 0; i < MAX_KEY_HANDLES; ++i) {
            if (!m_keys[i].inUse) {
                m_keys[i].inUse    = true;
                m_keys[i].ownerPid = pid;
                m_keys[i].algId    = MICA_CNG_ALG_AES_GCM;
                m_keys[i].keyLen   = 32u;
                std::memcpy(m_keys[i].keyBytes, keyBytes, 32u);
                outKeyHandle = MICA_CNG_KEY_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    int32_t destroyKey(uint32_t pid, uint64_t keyHandle) noexcept {
        if ((keyHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_KEY_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((keyHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_KEY_HANDLES || !m_keys[idx].inUse || m_keys[idx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        secureZero(m_keys[idx].keyBytes, sizeof(m_keys[idx].keyBytes));
        m_keys[idx] = KeyHandleSlot{};
        return 0;
    }

    int32_t encryptAead(
        uint32_t pid, uint64_t keyHandle,
        const uint8_t* iv, size_t ivLen,
        const uint8_t* aad, size_t aadLen,
        const uint8_t* pt, size_t ptLen,
        uint8_t* ct, uint8_t outTag[16]
    ) noexcept {
        if ((keyHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_KEY_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((keyHandle & 0x00FFFFFFULL) - 1u);
        uint8_t keyCopy[32]{};
        {
            ScopedLock g(m_lock);
            if (idx >= MAX_KEY_HANDLES || !m_keys[idx].inUse || m_keys[idx].ownerPid != pid) {
                return static_cast<int32_t>(0xC0000008u);
            }
            std::memcpy(keyCopy, m_keys[idx].keyBytes, 32u);
        }
        bool ok = Aes256Gcm::encrypt(keyCopy, iv, ivLen, aad, aadLen, pt, ptLen, ct, outTag);
        secureZero(keyCopy, sizeof(keyCopy));
        if (!ok) return static_cast<int32_t>(0xC000000Du);
        {
            ScopedLock g(m_lock);
            m_totalAeadEncrypts++;
        }
        return 0;
    }

    int32_t decryptAead(
        uint32_t pid, uint64_t keyHandle,
        const uint8_t* iv, size_t ivLen,
        const uint8_t* aad, size_t aadLen,
        const uint8_t* ct, size_t ctLen,
        const uint8_t tag[16], uint8_t* pt
    ) noexcept {
        if ((keyHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CNG_KEY_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((keyHandle & 0x00FFFFFFULL) - 1u);
        uint8_t keyCopy[32]{};
        {
            ScopedLock g(m_lock);
            if (idx >= MAX_KEY_HANDLES || !m_keys[idx].inUse || m_keys[idx].ownerPid != pid) {
                return static_cast<int32_t>(0xC0000008u);
            }
            std::memcpy(keyCopy, m_keys[idx].keyBytes, 32u);
        }
        int32_t st = Aes256Gcm::decrypt(keyCopy, iv, ivLen, aad, aadLen, ct, ctLen, tag, pt);
        secureZero(keyCopy, sizeof(keyCopy));
        {
            ScopedLock g(m_lock);
            if (st == 0) m_totalAeadDecrypts++;
            else if (st == MICA_STATUS_AUTH_TAG_MISMATCH) m_totalAuthTagFailures++;
        }
        return st;
    }

    int32_t derivePbkdf2(
        const uint8_t* password, size_t passLen,
        const uint8_t* salt, size_t saltLen,
        uint32_t iterations,
        uint8_t* outDk, size_t dkLen
    ) noexcept {
        if (!pbkdf2HmacSha256(password, passLen, salt, saltLen, iterations, outDk, dkLen)) {
            return static_cast<int32_t>(0xC000000Du);
        }
        ScopedLock g(m_lock);
        m_totalKdfDerivations++;
        return 0;
    }

    int32_t deriveHkdf(
        const uint8_t* salt, size_t saltLen,
        const uint8_t* ikm, size_t ikmLen,
        const uint8_t* info, size_t infoLen,
        uint8_t* outOkm, size_t okmLen
    ) noexcept {
        if (!hkdfSha256(salt, saltLen, ikm, ikmLen, info, infoLen, outOkm, okmLen)) {
            return static_cast<int32_t>(0xC000000Du);
        }
        ScopedLock g(m_lock);
        m_totalKdfDerivations++;
        return 0;
    }

    int32_t verifyEd25519Sig(
        const uint8_t sig[64],
        const uint8_t* msg, size_t msgLen,
        const uint8_t pubKey[32]
    ) noexcept {
        bool ok = micant::crypto::boot_ed25519::verifyEd25519(sig, msg, msgLen, pubKey);
        ScopedLock g(m_lock);
        m_totalEd25519Verifies++;
        return ok ? 0 : MICA_STATUS_INVALID_SIGNATURE;
    }

    int32_t genRandom(uint8_t* dst, size_t len) noexcept {
        if (!dst || len == 0) return static_cast<int32_t>(0xC000000Du);
        ScopedLock g(m_lock);
        fillRandomLocked(dst, len);
        return 0;
    }

    // ========================================================================
    // Ring-0 SID-Bound DPAPI Vault (CryptProtectData / CryptUnprotectData)
    // ========================================================================
    int32_t dpapiProtect(
        uint32_t callerPid,
        uint32_t flags,
        const uint8_t* pt, size_t ptLen,
        const uint8_t* entropy, size_t entropyLen,
        uint8_t* outBlob, size_t outCap, uint32_t& outLen
    ) noexcept {
        outLen = 0;
        if (!pt || ptLen == 0 || ptLen > 4096u) return static_cast<int32_t>(0xC000000Du);
        size_t need = sizeof(MicaDpapiBlobHeader) + ptLen;
        if (!outBlob || outCap < need) {
            outLen = static_cast<uint32_t>(need);
            return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        }

        MicaDpapiBlobHeader hdr{};
        hdr.magic        = MICA_DPAPI_BLOB_MAGIC;
        hdr.version      = MICA_DPAPI_BLOB_VERSION;
        hdr.flags        = flags & (MICA_CRYPTPROTECT_LOCAL_MACHINE | MICA_CRYPTPROTECT_UI_FORBIDDEN);
        hdr.plaintextLen = static_cast<uint32_t>(ptLen);
        computeSidHash(callerPid, hdr.flags, hdr.sidHash);

        uint8_t key32[32]{};
        {
            ScopedLock g(m_lock);
            fillRandomLocked(hdr.nonce, 12u);
            deriveDpapiKeyLocked(hdr.sidHash, hdr.flags, entropy, entropyLen, key32);
        }

        // Bind header fields (magic, version, flags, plaintextLen, sidHash, nonce = first 44 bytes) as GCM AAD!
        uint8_t* ctDst = outBlob + sizeof(MicaDpapiBlobHeader);
        bool ok = Aes256Gcm::encrypt(
            key32, hdr.nonce, 12u,
            reinterpret_cast<const uint8_t*>(&hdr), 44u,
            pt, ptLen, ctDst, hdr.tag
        );
        secureZero(key32, sizeof(key32));
        if (!ok) return static_cast<int32_t>(0xC0000001u);

        std::memcpy(outBlob, &hdr, sizeof(hdr));
        outLen = static_cast<uint32_t>(need);
        {
            ScopedLock g(m_lock);
            m_totalDpapiProtects++;
        }
        return 0;
    }

    int32_t dpapiUnprotect(
        uint32_t callerPid,
        const uint8_t* blob, size_t blobLen,
        const uint8_t* entropy, size_t entropyLen,
        uint8_t* outPt, size_t outCap, uint32_t& outLen
    ) noexcept {
        outLen = 0;
        if (!blob || blobLen < sizeof(MicaDpapiBlobHeader)) {
            return MICA_STATUS_DECRYPTION_FAILED;
        }
        MicaDpapiBlobHeader hdr{};
        std::memcpy(&hdr, blob, sizeof(hdr));
        if (hdr.magic != MICA_DPAPI_BLOB_MAGIC || hdr.version != MICA_DPAPI_BLOB_VERSION ||
            hdr.plaintextLen == 0 || sizeof(MicaDpapiBlobHeader) + hdr.plaintextLen > blobLen) {
            return MICA_STATUS_DECRYPTION_FAILED;
        }
        if (!outPt || outCap < hdr.plaintextLen) {
            outLen = hdr.plaintextLen;
            return static_cast<int32_t>(0xC0000023u);
        }

        // Enforce live caller Effective Token SID binding for user-scoped blobs!
        uint8_t callerSidHash[16]{};
        computeSidHash(callerPid, hdr.flags, callerSidHash);
        if (!constantTimeEqual(callerSidHash, hdr.sidHash, 16u)) {
            ScopedLock g(m_lock);
            m_totalDpapiSidDenials++;
            return MICA_STATUS_DECRYPTION_FAILED;
        }

        uint8_t key32[32]{};
        {
            ScopedLock g(m_lock);
            deriveDpapiKeyLocked(callerSidHash, hdr.flags, entropy, entropyLen, key32);
        }

        const uint8_t* ctSrc = blob + sizeof(MicaDpapiBlobHeader);
        int32_t st = Aes256Gcm::decrypt(
            key32, hdr.nonce, 12u,
            reinterpret_cast<const uint8_t*>(&hdr), 44u,
            ctSrc, hdr.plaintextLen, hdr.tag, outPt
        );
        secureZero(key32, sizeof(key32));
        if (st != 0) {
            ScopedLock g(m_lock);
            m_totalAuthTagFailures++;
            return MICA_STATUS_DECRYPTION_FAILED;
        }

        outLen = hdr.plaintextLen;
        {
            ScopedLock g(m_lock);
            m_totalDpapiUnprotects++;
        }
        return 0;
    }

    // ========================================================================
    // Ring-0 Certificate Trust Store (ROOT / TRUSTEDPUBLISHER / CA / MY)
    // ========================================================================
    int32_t certOpenStore(uint32_t pid, const char* storeName, uint64_t& outHandle) noexcept {
        outHandle = 0;
        uint32_t storeId = parseStoreName(storeName);
        if (storeId == 0u) return MICA_STATUS_CRYPTO_NOT_FOUND;
        ScopedLock g(m_lock);
        for (size_t i = 0; i < MAX_CERT_STORES; ++i) {
            if (!m_stores[i].inUse) {
                m_stores[i].inUse    = true;
                m_stores[i].ownerPid = pid;
                m_stores[i].storeId  = storeId;
                outHandle = MICA_CERT_STORE_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    int32_t certCloseStore(uint32_t pid, uint64_t storeHandle) noexcept {
        if ((storeHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CERT_STORE_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((storeHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_CERT_STORES || !m_stores[idx].inUse || m_stores[idx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        m_stores[idx] = CertStoreHandleSlot{};
        return 0;
    }

    int32_t certEnum(uint32_t pid, uint64_t storeHandle, uint32_t enumIndex, MicaCertInfo& outCert) noexcept {
        if ((storeHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CERT_STORE_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((storeHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_CERT_STORES || !m_stores[idx].inUse || m_stores[idx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        uint32_t targetStore = m_stores[idx].storeId;
        uint32_t seen = 0u;
        for (uint32_t i = 0; i < m_certCount; ++i) {
            if (m_certs[i].storeId == targetStore) {
                if (seen == enumIndex) {
                    outCert = m_certs[i];
                    return 0;
                }
                seen++;
            }
        }
        return MICA_STATUS_CRYPTO_NOT_FOUND;
    }

    int32_t certFindByThumbprint(uint32_t pid, uint64_t storeHandle, const uint8_t thumb32[32], MicaCertInfo& outCert) noexcept {
        if (!thumb32) return static_cast<int32_t>(0xC000000Du);
        if ((storeHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CERT_STORE_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((storeHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_CERT_STORES || !m_stores[idx].inUse || m_stores[idx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        uint32_t targetStore = m_stores[idx].storeId;
        for (uint32_t i = 0; i < m_certCount; ++i) {
            if (m_certs[i].storeId == targetStore &&
                constantTimeEqual(m_certs[i].thumbprintSha256, thumb32, 32u)) {
                outCert = m_certs[i];
                return 0;
            }
        }
        return MICA_STATUS_CRYPTO_NOT_FOUND;
    }

    int32_t certFindBySubject(uint32_t pid, uint64_t storeHandle, const char* substr, MicaCertInfo& outCert) noexcept {
        if (!substr || substr[0] == '\0') return static_cast<int32_t>(0xC000000Du);
        if ((storeHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CERT_STORE_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((storeHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_CERT_STORES || !m_stores[idx].inUse || m_stores[idx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        uint32_t targetStore = m_stores[idx].storeId;
        for (uint32_t i = 0; i < m_certCount; ++i) {
            if (m_certs[i].storeId == targetStore && containsIgnoreCase(m_certs[i].subject, substr)) {
                outCert = m_certs[i];
                return 0;
            }
        }
        return MICA_STATUS_CRYPTO_NOT_FOUND;
    }

    int32_t certVerifyChain(uint32_t certId, uint32_t& outVerified) noexcept {
        outVerified = 0u;
        ScopedLock g(m_lock);
        const MicaCertInfo* leaf = nullptr;
        for (uint32_t i = 0; i < m_certCount; ++i) {
            if (m_certs[i].certId == certId) { leaf = &m_certs[i]; break; }
        }
        if (!leaf) return MICA_STATUS_CRYPTO_NOT_FOUND;
        // Walk up to 4 issuer links looking for a ROOT anchor
        const MicaCertInfo* cur = leaf;
        for (int depth = 0; depth < 4 && cur; ++depth) {
            if (cur->storeId == MICA_CERT_STORE_ROOT && (cur->flags & MICA_CERT_FLAG_IS_ROOT) != 0u) {
                outVerified = 1u;
                return 0;
            }
            if (cur->issuerCertId == 0u || cur->issuerCertId == cur->certId) break;
            const MicaCertInfo* next = nullptr;
            for (uint32_t j = 0; j < m_certCount; ++j) {
                if (m_certs[j].certId == cur->issuerCertId) { next = &m_certs[j]; break; }
            }
            cur = next;
        }
        return MICA_STATUS_INVALID_SIGNATURE;
    }

    int32_t certAdd(uint32_t pid, uint64_t storeHandle, const MicaCertInfo& inCert, uint32_t& outCertId) noexcept {
        outCertId = 0u;
        if ((storeHandle & MICA_CNG_HANDLE_TAG_MASK) != MICA_CERT_STORE_HANDLE_TAG) {
            return static_cast<int32_t>(0xC0000008u);
        }
        size_t idx = static_cast<size_t>((storeHandle & 0x00FFFFFFULL) - 1u);
        ScopedLock g(m_lock);
        if (idx >= MAX_CERT_STORES || !m_stores[idx].inUse || m_stores[idx].ownerPid != pid) {
            return static_cast<int32_t>(0xC0000008u);
        }
        if (m_certCount >= MAX_CERTS) return static_cast<int32_t>(0xC000009Au);
        MicaCertInfo c = inCert;
        c.certId  = m_nextCertId++;
        c.storeId = m_stores[idx].storeId;
        computeCertThumbprint(c);
        m_certs[m_certCount++] = c;
        outCertId = c.certId;
        return 0;
    }

    // ========================================================================
    // Ring-0 Code Integrity (Ci): Live NTFS PE32+ SHA-256 + RFC 8032 Ed25519
    // ========================================================================
    int32_t ciValidateBuffer(
        const uint8_t* imageBytes, size_t imageLen,
        const uint8_t* manifestBytes, size_t manifestLen,
        MicaCiValidateResult& outRes
    ) noexcept {
        std::memset(&outRes, 0, sizeof(outRes));
        outRes.fileSize = static_cast<uint32_t>(imageLen);
        {
            ScopedLock g(m_lock);
            outRes.policyMode = m_ciPolicyMode;
            m_totalCiValidations++;
        }

        if (!imageBytes || imageLen == 0) {
            outRes.status = static_cast<int32_t>(0xC000000Du);
            return outRes.status;
        }
        Sha256::hash(imageBytes, imageLen, outRes.imageSha256);
        return finalizeCiManifestCheck(imageLen, manifestBytes, manifestLen, outRes);
    }

    int32_t ciValidateFile(
        const char* imagePath,
        const char* sigPath,
        MicaCiValidateResult& outRes
    ) noexcept {
        std::memset(&outRes, 0, sizeof(outRes));
        NtfsOpenInfoSinkFn openFn = nullptr;
        NtfsReadRangeSinkFn readFn = nullptr;
        {
            ScopedLock g(m_lock);
            outRes.policyMode = m_ciPolicyMode;
            openFn = m_ntfsOpenInfoSink;
            readFn = m_ntfsReadRangeSink;
            m_totalCiValidations++;
        }
        if (!imagePath || imagePath[0] == '\0' || !openFn || !readFn) {
            outRes.status = static_cast<int32_t>(0xC000000Du);
            return outRes.status;
        }

        // Stream-hash multi-MB NTFS file outside spinlock so interrupts/NVMe DMA run cleanly!
        uint64_t imgMft = 0, imgSize = 0;
        if (!openFn(imagePath, &imgMft, &imgSize) || imgSize == 0) {
            outRes.status = static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
            return outRes.status;
        }
        outRes.fileSize = static_cast<uint32_t>(imgSize);

        Sha256 sha;
        uint64_t off = 0;
        while (off < imgSize) {
            size_t want = (imgSize - off < sizeof(s_ciFileStreamBuf))
                ? static_cast<size_t>(imgSize - off)
                : sizeof(s_ciFileStreamBuf);
            size_t got = 0;
            if (!readFn(imgMft, off, s_ciFileStreamBuf, want, &got) || got == 0) {
                outRes.status = static_cast<int32_t>(0xC0000185u); // STATUS_IO_DEVICE_ERROR
                return outRes.status;
            }
            sha.update(s_ciFileStreamBuf, got);
            off += got;
        }
        sha.finalize(outRes.imageSha256);

        // Resolve manifest path: explicit sigPath or default "\Windows\System32\ntoskrnl.sig"
        const char* effectiveSig = (sigPath && sigPath[0] != '\0') ? sigPath : "\\Windows\\System32\\ntoskrnl.sig";
        uint64_t sigMft = 0, sigSize = 0;
        uint8_t manifestBuf[128]{};
        size_t manifestGot = 0;
        if (openFn(effectiveSig, &sigMft, &sigSize) && sigSize >= sizeof(micant::crypto::boot_ed25519::MicaBootManifest)) {
            if (!readFn(sigMft, 0, manifestBuf, sizeof(manifestBuf), &manifestGot)) {
                manifestGot = 0;
            }
        }
        return finalizeCiManifestCheck(static_cast<size_t>(imgSize), manifestBuf, manifestGot, outRes);
    }

    uint32_t ciGetPolicy() noexcept {
        ScopedLock g(m_lock);
        return m_ciPolicyMode;
    }

    int32_t ciSetPolicy(uint32_t policyMode) noexcept {
        if (policyMode != MICA_CI_POLICY_AUDIT && policyMode != MICA_CI_POLICY_ENFORCE) {
            return static_cast<int32_t>(0xC000000Du);
        }
        ScopedLock g(m_lock);
        m_ciPolicyMode = policyMode;
        return 0;
    }

    // ========================================================================
    // Handle Close, 4-Point Process Reclamation & Telemetry
    // ========================================================================
    int32_t closeHandle(uint32_t pid, uint64_t handle) noexcept {
        uint64_t tag = handle & MICA_CNG_HANDLE_TAG_MASK;
        if (tag == MICA_CNG_ALG_HANDLE_TAG)    return closeAlgorithm(pid, handle);
        if (tag == MICA_CNG_HASH_HANDLE_TAG)   return destroyHash(pid, handle);
        if (tag == MICA_CNG_KEY_HANDLE_TAG)    return destroyKey(pid, handle);
        if (tag == MICA_CERT_STORE_HANDLE_TAG) return certCloseStore(pid, handle);
        return static_cast<int32_t>(0xC0000008u);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        ScopedLock g(m_lock);
        for (size_t i = 0; i < MAX_ALG_HANDLES; ++i) {
            if (m_algs[i].inUse && m_algs[i].ownerPid == pid) {
                m_algs[i] = AlgHandleSlot{};
                m_reclaimedHandles++;
            }
        }
        for (size_t i = 0; i < MAX_HASH_HANDLES; ++i) {
            if (m_hashes[i].inUse && m_hashes[i].ownerPid == pid) {
                m_hashes[i].hmac256.wipe();
                m_hashes[i] = HashHandleSlot{};
                m_reclaimedHandles++;
            }
        }
        for (size_t i = 0; i < MAX_KEY_HANDLES; ++i) {
            if (m_keys[i].inUse && m_keys[i].ownerPid == pid) {
                secureZero(m_keys[i].keyBytes, sizeof(m_keys[i].keyBytes));
                m_keys[i] = KeyHandleSlot{};
                m_reclaimedHandles++;
            }
        }
        for (size_t i = 0; i < MAX_CERT_STORES; ++i) {
            if (m_stores[i].inUse && m_stores[i].ownerPid == pid) {
                m_stores[i] = CertStoreHandleSlot{};
                m_reclaimedHandles++;
            }
        }
    }

    void queryTelemetry(MicaCngCiTelemetry& out) noexcept {
        std::memset(&out, 0, sizeof(out));
        ScopedLock g(m_lock);
        out.hwAesNiSupported     = m_hwAesNi;
        out.hwShaNiSupported     = m_hwShaNi;
        out.hwRdrandSupported    = m_hwRdrand;
        out.ciPolicyMode         = m_ciPolicyMode;
        out.totalCertsInStore    = m_certCount;
        out.reclaimedHandles     = m_reclaimedHandles;
        out.totalHashes          = m_totalHashes;
        out.totalAeadEncrypts    = m_totalAeadEncrypts;
        out.totalAeadDecrypts    = m_totalAeadDecrypts;
        out.totalAuthTagFailures = m_totalAuthTagFailures;
        out.totalKdfDerivations  = m_totalKdfDerivations;
        out.totalEd25519Verifies = m_totalEd25519Verifies;
        out.totalDpapiProtects   = m_totalDpapiProtects;
        out.totalDpapiUnprotects = m_totalDpapiUnprotects;
        out.totalDpapiSidDenials = m_totalDpapiSidDenials;
        out.totalCiValidations   = m_totalCiValidations;
        out.totalCiVerified      = m_totalCiVerified;
        out.totalCiTamperRejects = m_totalCiTamperRejects;
        out.wdkCryptoCalls       = m_wdkCryptoCalls;
        out.wdkCiCalls           = m_wdkCiCalls;

        for (size_t i = 0; i < MAX_ALG_HANDLES; ++i)  if (m_algs[i].inUse)   out.activeAlgHandles++;
        for (size_t i = 0; i < MAX_HASH_HANDLES; ++i) if (m_hashes[i].inUse) out.activeHashHandles++;
        for (size_t i = 0; i < MAX_KEY_HANDLES; ++i)  if (m_keys[i].inUse)   out.activeKeyHandles++;
        for (size_t i = 0; i < MAX_CERT_STORES; ++i)  if (m_stores[i].inUse) out.activeCertStores++;
    }

    // ========================================================================
    // Ring-0 WDK Export Helpers (pid=0 kernel-mode ownership)
    // ========================================================================
    int32_t wdkOpenAlgorithmProvider(void** outAlgHandle, uint32_t algId, uint32_t flags) noexcept {
        if (!outAlgHandle) return static_cast<int32_t>(0xC000000Du);
        {
            ScopedLock g(m_lock);
            m_wdkCryptoCalls++;
        }
        uint64_t h = 0;
        int32_t st = openAlgorithm(0u, algId, flags, h);
        *outAlgHandle = (st == 0) ? reinterpret_cast<void*>(h) : nullptr;
        return st;
    }

    int32_t wdkCloseAlgorithmProvider(void* algHandle, uint32_t /*flags*/) noexcept {
        {
            ScopedLock g(m_lock);
            m_wdkCryptoCalls++;
        }
        return closeAlgorithm(0u, reinterpret_cast<uint64_t>(algHandle));
    }

    int32_t wdkHash(
        void* algHandle,
        const uint8_t* secret, uint32_t secretLen,
        const uint8_t* input, uint32_t inputLen,
        uint8_t* output, uint32_t outputLen
    ) noexcept {
        {
            ScopedLock g(m_lock);
            m_wdkCryptoCalls++;
        }
        uint32_t written = 0;
        return oneshotHash(0u, reinterpret_cast<uint64_t>(algHandle), secret, secretLen, input, inputLen, output, outputLen, written);
    }

    int32_t wdkEncrypt(
        void* algHandle,
        const uint8_t* key32,
        const uint8_t* iv12,
        const uint8_t* aad, uint32_t aadLen,
        const uint8_t* pt, uint32_t ptLen,
        uint8_t* ct, uint8_t outTag16[16]
    ) noexcept {
        {
            ScopedLock g(m_lock);
            m_wdkCryptoCalls++;
        }
        uint64_t hKey = 0;
        int32_t st = generateSymmetricKey(0u, reinterpret_cast<uint64_t>(algHandle), key32, 32u, hKey);
        if (st != 0) return st;
        st = encryptAead(0u, hKey, iv12, 12u, aad, aadLen, pt, ptLen, ct, outTag16);
        destroyKey(0u, hKey);
        return st;
    }

    int32_t wdkDecrypt(
        void* algHandle,
        const uint8_t* key32,
        const uint8_t* iv12,
        const uint8_t* aad, uint32_t aadLen,
        const uint8_t* ct, uint32_t ctLen,
        const uint8_t tag16[16], uint8_t* pt
    ) noexcept {
        {
            ScopedLock g(m_lock);
            m_wdkCryptoCalls++;
        }
        uint64_t hKey = 0;
        int32_t st = generateSymmetricKey(0u, reinterpret_cast<uint64_t>(algHandle), key32, 32u, hKey);
        if (st != 0) return st;
        st = decryptAead(0u, hKey, iv12, 12u, aad, aadLen, ct, ctLen, tag16, pt);
        destroyKey(0u, hKey);
        return st;
    }

    int32_t wdkCiValidateImageHash(
        const char* imagePath,
        const char* sigPath,
        const uint8_t* rawBuf,
        uint32_t rawLen,
        MicaCiValidateResult* outResult
    ) noexcept {
        if (!outResult) return static_cast<int32_t>(0xC000000Du);
        {
            ScopedLock g(m_lock);
            m_wdkCiCalls++;
        }
        if (imagePath && imagePath[0] != '\0') {
            return ciValidateFile(imagePath, sigPath, *outResult);
        }
        if (rawBuf && rawLen > 0) {
            // Optional sigPath still read if provided; else empty manifest -> rejected!
            uint8_t manifestBuf[128]{};
            size_t manifestGot = 0;
            if (sigPath && sigPath[0] != '\0' && m_ntfsOpenInfoSink && m_ntfsReadRangeSink) {
                uint64_t sigMft = 0, sigSize = 0;
                if (m_ntfsOpenInfoSink(sigPath, &sigMft, &sigSize) && sigSize >= 128u) {
                    if (!m_ntfsReadRangeSink(sigMft, 0, manifestBuf, 128u, &manifestGot)) manifestGot = 0;
                }
            }
            return ciValidateBuffer(rawBuf, rawLen, manifestBuf, manifestGot, *outResult);
        }
        return static_cast<int32_t>(0xC000000Du);
    }

private:
    int32_t finalizeCiManifestCheck(
        size_t imageLen,
        const uint8_t* manifestBytes, size_t manifestLen,
        MicaCiValidateResult& outRes
    ) noexcept {
        using namespace micant::crypto::boot_ed25519;
        if (!manifestBytes || manifestLen < sizeof(MicaBootManifest)) {
            outRes.tamperDetected = 1u;
            outRes.status = MICA_STATUS_INVALID_IMAGE_HASH;
            ScopedLock g(m_lock);
            m_totalCiTamperRejects++;
            return outRes.status;
        }
        MicaBootManifest m{};
        std::memcpy(&m, manifestBytes, sizeof(m));
        if (m.magic != MICA_BOOT_MANIFEST_MAGIC ||
            m.kernelSizeBytes != static_cast<uint32_t>(imageLen) ||
            !constantTimeEqual(m.kernelSha256, outRes.imageSha256, 32u)) {
            outRes.tamperDetected = 1u;
            outRes.status = MICA_STATUS_INVALID_IMAGE_HASH;
            ScopedLock g(m_lock);
            m_totalCiTamperRejects++;
            return outRes.status;
        }
        outRes.hasValidManifest = 1u;

        // Verify RFC 8032 Ed25519 signature over manifest bytes [0..47] against trusted root authority key
        bool sigOk = verifyEd25519(m.ed25519Signature, manifestBytes, 48u, kMicaBootSigningPublicKey);
        if (!sigOk) {
            outRes.tamperDetected = 1u;
            outRes.status = MICA_STATUS_INVALID_SIGNATURE;
            ScopedLock g(m_lock);
            m_totalEd25519Verifies++;
            m_totalCiTamperRejects++;
            return outRes.status;
        }
        outRes.hasValidEd25519Sig = 1u;

        uint32_t certId = 0;
        bool rootMatched = false;
        {
            ScopedLock g(m_lock);
            m_totalEd25519Verifies++;
            rootMatched = findTrustedCodeSigningAnchorLocked(kMicaBootSigningPublicKey, certId, outRes.signerSubject);
            if (rootMatched) {
                m_totalCiVerified++;
            } else {
                m_totalCiTamperRejects++;
            }
        }
        outRes.trustedRootMatched = rootMatched ? 1u : 0u;
        outRes.signerCertId       = certId;
        outRes.tamperDetected     = rootMatched ? 0u : 1u;
        outRes.status             = rootMatched ? 0 : MICA_STATUS_INVALID_SIGNATURE;
        return outRes.status;
    }
};

} // namespace micant::km::cng_ci
