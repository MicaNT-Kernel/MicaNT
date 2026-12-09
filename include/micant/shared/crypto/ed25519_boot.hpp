// ============================================================================
// MicaNT: Sovereign Clean-Room RFC 8032 Ed25519 & FIPS 180-4 SHA-512
//         Boot Integrity Verification Library
// (include/micant/shared/crypto/ed25519_boot.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 cryptographic boot verification
//   shared between BOOTX64.EFI (UEFI OS Loader) and ntoskrnl.exe:
//     - Full FIPS 180-4 SHA-512 (64-bit rounds, 64-byte digest)
//     - Full RFC 8032 Ed25519 signature verification over Curve25519 twisted
//       Edwards curve (-x^2 + y^2 = 1 + d*x^2*y^2 mod 2^255-19) in extended
//       projective coordinates (X:Y:Z:T) using overflow-free 16-bit signed limbs
//     - Canonical MicaBootManifest (128 B) binary format for \EFI\MicaNT\ntoskrnl.sig
//
// Clean-Room ISO C++23. Zero OpenSSL, zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>

namespace micant::crypto::boot_ed25519 {

inline constexpr uint64_t MICA_BOOT_MANIFEST_MAGIC = 0x4D49434153494731ULL; // "MICASIG1"

// Signed 128-byte kernel boot manifest (\EFI\MicaNT\ntoskrnl.sig)
struct MicaBootManifest {
    uint64_t magic{0};
    uint32_t version{1};
    uint32_t kernelSizeBytes{0};
    uint8_t  kernelSha256[32]{};
    uint8_t  ed25519Signature[64]{}; // RFC 8032 signature over bytes [0..47] of this manifest
    uint8_t  reserved[16]{};
};
static_assert(sizeof(MicaBootManifest) == 128, "MicaBootManifest must be exactly 128 bytes");

// ============================================================================
// 1. Clean-Room FIPS 180-4 SHA-512
// ============================================================================
class Sha512 {
private:
    uint64_t m_h[8]{
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    uint8_t  m_buf[128]{};
    size_t   m_bufLen{0};
    uint64_t m_totalLow{0};
    uint64_t m_totalHigh{0};

    static inline uint64_t rotr64(uint64_t x, unsigned n) noexcept {
        return (x >> n) | (x << (64u - n));
    }

    void compress(const uint8_t block[128]) noexcept {
        static constexpr uint64_t K[80] = {
            0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
            0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
            0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
            0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
            0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
            0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
            0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
            0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
            0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
            0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
            0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
            0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
            0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
            0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
            0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
            0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
            0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
            0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
            0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
            0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
        };

        uint64_t w[80]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint64_t>(block[i * 8 + 0]) << 56) |
                   (static_cast<uint64_t>(block[i * 8 + 1]) << 48) |
                   (static_cast<uint64_t>(block[i * 8 + 2]) << 40) |
                   (static_cast<uint64_t>(block[i * 8 + 3]) << 32) |
                   (static_cast<uint64_t>(block[i * 8 + 4]) << 24) |
                   (static_cast<uint64_t>(block[i * 8 + 5]) << 16) |
                   (static_cast<uint64_t>(block[i * 8 + 6]) << 8)  |
                   (static_cast<uint64_t>(block[i * 8 + 7]));
        }
        for (int i = 16; i < 80; ++i) {
            uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8)  ^ (w[i - 15] >> 7);
            uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61)  ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint64_t a = m_h[0], b = m_h[1], c = m_h[2], d = m_h[3];
        uint64_t e = m_h[4], f = m_h[5], g = m_h[6], h = m_h[7];
        for (int i = 0; i < 80; ++i) {
            uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            uint64_t ch = (e & f) ^ ((~e) & g);
            uint64_t t1 = h + S1 + ch + K[i] + w[i];
            uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint64_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        m_h[0] += a; m_h[1] += b; m_h[2] += c; m_h[3] += d;
        m_h[4] += e; m_h[5] += f; m_h[6] += g; m_h[7] += h;
    }

public:
    void update(const uint8_t* data, size_t len) noexcept {
        if (!data || len == 0) return;
        uint64_t addBits = static_cast<uint64_t>(len) * 8ULL;
        if (m_totalLow + addBits < m_totalLow) m_totalHigh++;
        m_totalLow += addBits;

        size_t pos = 0;
        if (m_bufLen > 0) {
            size_t need = 128u - m_bufLen;
            size_t take = (len < need) ? len : need;
            std::memcpy(m_buf + m_bufLen, data, take);
            m_bufLen += take;
            pos += take;
            if (m_bufLen == 128u) {
                compress(m_buf);
                m_bufLen = 0;
            }
        }
        while (pos + 128u <= len) {
            compress(data + pos);
            pos += 128u;
        }
        if (pos < len) {
            m_bufLen = len - pos;
            std::memcpy(m_buf, data + pos, m_bufLen);
        }
    }

    void finalize(uint8_t out[64]) noexcept {
        m_buf[m_bufLen++] = 0x80u;
        if (m_bufLen > 112u) {
            while (m_bufLen < 128u) m_buf[m_bufLen++] = 0;
            compress(m_buf);
            m_bufLen = 0;
        }
        while (m_bufLen < 112u) m_buf[m_bufLen++] = 0;
        for (int i = 0; i < 8; ++i) {
            m_buf[112 + i] = static_cast<uint8_t>((m_totalHigh >> (56 - i * 8)) & 0xFFu);
            m_buf[120 + i] = static_cast<uint8_t>((m_totalLow  >> (56 - i * 8)) & 0xFFu);
        }
        compress(m_buf);
        for (int i = 0; i < 8; ++i) {
            for (int b = 0; b < 8; ++b) {
                out[i * 8 + b] = static_cast<uint8_t>((m_h[i] >> (56 - b * 8)) & 0xFFu);
            }
        }
    }
};

// ============================================================================
// 2. Clean-Room RFC 8032 Ed25519 Field & Twisted Edwards Group Arithmetic
// ============================================================================
namespace detail {

using Fe = int64_t[16]; // 16 signed 16-bit limbs representing elements of GF(2^255 - 19)

static constexpr int64_t kD[16] = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static constexpr int64_t kD2[16] = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static constexpr int64_t kBx[16] = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static constexpr int64_t kBy[16] = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static constexpr int64_t kSqrtM1[16] = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

// Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian bytes)
static constexpr uint8_t kOrderL[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static inline void feZero(Fe out) noexcept {
    for (int i = 0; i < 16; ++i) out[i] = 0;
}

static inline void feOne(Fe out) noexcept {
    feZero(out);
    out[0] = 1;
}

static inline void feCopy(Fe out, const Fe in) noexcept {
    for (int i = 0; i < 16; ++i) out[i] = in[i];
}

static inline void feCarry(Fe o) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static inline void feSwap(Fe p, Fe q, int b) noexcept {
    int64_t mask = -static_cast<int64_t>(b & 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static inline void feAdd(Fe out, const Fe a, const Fe b) noexcept {
    for (int i = 0; i < 16; ++i) out[i] = a[i] + b[i];
}

static inline void feSub(Fe out, const Fe a, const Fe b) noexcept {
    for (int i = 0; i < 16; ++i) out[i] = a[i] - b[i];
}

static inline void feMul(Fe out, const Fe a, const Fe b) noexcept {
    int64_t t[31]{};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) t[i] += 38LL * t[i + 16];
    for (int i = 0; i < 16; ++i) out[i] = t[i];
    feCarry(out);
    feCarry(out);
}

static inline void feSq(Fe out, const Fe a) noexcept {
    feMul(out, a, a);
}

static inline void feInv(Fe out, const Fe in) noexcept {
    Fe c{};
    feCopy(c, in);
    for (int a = 253; a >= 0; --a) {
        feSq(c, c);
        if (a != 2 && a != 4) feMul(c, c, in);
    }
    feCopy(out, c);
}

static inline void fePow2523(Fe out, const Fe in) noexcept {
    Fe c{};
    feCopy(c, in);
    for (int a = 250; a >= 0; --a) {
        feSq(c, c);
        if (a != 1) feMul(c, c, in);
    }
    feCopy(out, c);
}

static inline void feFromBytes(Fe out, const uint8_t in[32]) noexcept {
    for (int i = 0; i < 16; ++i) {
        out[i] = static_cast<int64_t>(in[2 * i]) + (static_cast<int64_t>(in[2 * i + 1]) << 8);
    }
    out[15] &= 0x7FFFLL;
}

static inline void feToBytes(uint8_t out[32], const Fe in) noexcept {
    Fe t{}, m{};
    feCopy(t, in);
    feCarry(t);
    feCarry(t);
    feCarry(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        feSwap(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        out[2 * i]     = static_cast<uint8_t>(t[i] & 0xFF);
        out[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xFF);
    }
}

static inline bool feEqual(const Fe a, const Fe b) noexcept {
    uint8_t ba[32]{}, bb[32]{};
    feToBytes(ba, a);
    feToBytes(bb, b);
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= static_cast<uint8_t>(ba[i] ^ bb[i]);
    return diff == 0;
}

static inline uint8_t feParity(const Fe a) noexcept {
    uint8_t d[32]{};
    feToBytes(d, a);
    return static_cast<uint8_t>(d[0] & 1u);
}

struct PointExt {
    Fe x{}, y{}, z{}, t{};
};

static inline void pointIdentity(PointExt& p) noexcept {
    feZero(p.x);
    feOne(p.y);
    feOne(p.z);
    feZero(p.t);
}

static inline void pointAdd(PointExt& p, const PointExt& q) noexcept {
    Fe a{}, b{}, c{}, d{}, t{}, e{}, f{}, g{}, h{};
    feSub(a, p.y, p.x);
    feSub(t, q.y, q.x);
    feMul(a, a, t);
    feAdd(b, p.x, p.y);
    feAdd(t, q.x, q.y);
    feMul(b, b, t);
    feMul(c, p.t, q.t);
    feMul(c, c, kD2);
    feMul(d, p.z, q.z);
    feAdd(d, d, d);
    feSub(e, b, a);
    feSub(f, d, c);
    feAdd(g, d, c);
    feAdd(h, b, a);
    feMul(p.x, e, f);
    feMul(p.y, h, g);
    feMul(p.z, g, f);
    feMul(p.t, e, h);
}

static inline void pointCswap(PointExt& p, PointExt& q, int b) noexcept {
    feSwap(p.x, q.x, b);
    feSwap(p.y, q.y, b);
    feSwap(p.z, q.z, b);
    feSwap(p.t, q.t, b);
}

static inline void pointScalarMul(PointExt& out, const PointExt& base, const uint8_t s[32]) noexcept {
    PointExt p{};
    PointExt q = base;
    pointIdentity(p);
    for (int i = 255; i >= 0; --i) {
        int bit = (s[i >> 3] >> (i & 7)) & 1;
        pointCswap(p, q, bit);
        pointAdd(q, p);
        pointAdd(p, p);
        pointCswap(p, q, bit);
    }
    out = p;
}

static inline void pointScalarMulBase(PointExt& out, const uint8_t s[32]) noexcept {
    PointExt base{};
    feCopy(base.x, kBx);
    feCopy(base.y, kBy);
    feOne(base.z);
    feMul(base.t, base.x, base.y);
    pointScalarMul(out, base, s);
}

static inline void pointPack(uint8_t out[32], const PointExt& p) noexcept {
    Fe zi{}, tx{}, ty{};
    feInv(zi, p.z);
    feMul(tx, p.x, zi);
    feMul(ty, p.y, zi);
    feToBytes(out, ty);
    out[31] ^= static_cast<uint8_t>(feParity(tx) << 7);
}

static inline bool pointUnpackNeg(PointExt& out, const uint8_t enc[32]) noexcept {
    // Reject non-canonical y >= p (2^255 - 19)
    uint8_t yOnly[32]{};
    std::memcpy(yOnly, enc, 32);
    yOnly[31] &= 0x7Fu;
    static constexpr uint8_t kPrimeP[32] = {
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };
    bool lessThanP = false;
    for (int i = 31; i >= 0; --i) {
        if (yOnly[i] < kPrimeP[i]) { lessThanP = true; break; }
        if (yOnly[i] > kPrimeP[i]) return false;
    }
    if (!lessThanP) return false;

    feOne(out.z);
    feFromBytes(out.y, enc);
    Fe num{}, den{}, chk{}, t{};
    feSq(num, out.y);
    feMul(den, num, kD);
    feSub(num, num, out.z);  // u = y^2 - 1
    feAdd(den, out.z, den);  // v = d*y^2 + 1

    feSq(t, den);            // v^2
    feMul(t, t, den);        // v^3
    feSq(out.x, t);          // v^6
    feMul(out.x, out.x, den);// v^7
    feMul(out.x, out.x, num);// u * v^7
    fePow2523(out.x, out.x); // (u * v^7)^((p-5)/8)
    feMul(out.x, out.x, num);
    feMul(out.x, out.x, t);  // x = u * v^3 * (u * v^7)^((p-5)/8)

    feSq(chk, out.x);
    feMul(chk, chk, den);
    if (!feEqual(chk, num)) {
        feMul(out.x, out.x, kSqrtM1);
        feSq(chk, out.x);
        feMul(chk, chk, den);
        if (!feEqual(chk, num)) return false;
    }
    // Check sign bit (and negate x for -A in verification equation [S]B + [k](-A) = R)
    uint8_t wantSign = static_cast<uint8_t>(enc[31] >> 7);
    if (feParity(out.x) == wantSign) {
        Fe zero{};
        feZero(zero);
        feSub(out.x, zero, out.x);
    }
    feMul(out.t, out.x, out.y);
    return true;
}

static inline void reduceScalarModL(uint8_t out[32], const uint8_t in64[64]) noexcept {
    int64_t x[64]{};
    for (int i = 0; i < 64; ++i) x[i] = static_cast<int64_t>(in64[i]);
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16LL * x[i] * static_cast<int64_t>(kOrderL[j - (i - 32)]);
            carry = (x[j] + 128LL) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * static_cast<int64_t>(kOrderL[j]);
        carry = x[j] >> 8;
        x[j] &= 0xFF;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * static_cast<int64_t>(kOrderL[j]);
    }
    for (int i = 0; i < 32; ++i) {
        if (i < 31) x[i + 1] += x[i] >> 8;
        out[i] = static_cast<uint8_t>(x[i] & 0xFF);
    }
}

static inline bool scalarLessThanL(const uint8_t s[32]) noexcept {
    for (int i = 31; i >= 0; --i) {
        if (s[i] < kOrderL[i]) return true;
        if (s[i] > kOrderL[i]) return false;
    }
    return false;
}

} // namespace detail

/**
 * @brief Verify an RFC 8032 Ed25519 signature (64 bytes) over `msg` against 32-byte `publicKey`.
 */
inline bool verifyEd25519(
    const uint8_t signature[64],
    const uint8_t* msg,
    size_t msgLen,
    const uint8_t publicKey[32]
) noexcept {
    if (!signature || !publicKey) return false;
    if (msgLen > 0 && !msg) return false;

    // RFC 8032: S (bytes 32..63) MUST be strictly less than group order L
    if (!detail::scalarLessThanL(signature + 32)) return false;

    detail::PointExt negA{};
    if (!detail::pointUnpackNeg(negA, publicKey)) return false;

    // k = SHA-512(R || A || M) mod L
    Sha512 h{};
    h.update(signature, 32);
    h.update(publicKey, 32);
    if (msgLen > 0) h.update(msg, msgLen);
    uint8_t hDigest[64]{};
    h.finalize(hDigest);

    uint8_t kScalar[32]{};
    detail::reduceScalarModL(kScalar, hDigest);

    // R' = [S]B + [k](-A)
    detail::PointExt sB{}, kNegA{};
    detail::pointScalarMulBase(sB, signature + 32);
    detail::pointScalarMul(kNegA, negA, kScalar);
    detail::pointAdd(sB, kNegA);

    uint8_t checkR[32]{};
    detail::pointPack(checkR, sB);

    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) {
        diff |= static_cast<uint8_t>(checkR[i] ^ signature[i]);
    }
    return diff == 0;
}

// Clean-room MicaNT Boot Signing Authority Public Key (Ed25519, RFC 8032)
// Corresponds to the clean-room build signing key in scripts/build_sysroot.py
// (seed = SHA-256("MicaNT-CleanRoom-Boot-Signing-Key-v1"))
inline constexpr uint8_t kMicaBootSigningPublicKey[32] = {
    0x36, 0x47, 0xFB, 0xA8, 0xAB, 0x1E, 0xF1, 0x55,
    0x36, 0xE0, 0xD3, 0x16, 0xE0, 0xEE, 0x54, 0xF7,
    0x22, 0x7D, 0x17, 0x4B, 0x8B, 0x80, 0x58, 0x6B,
    0xD0, 0x2F, 0xED, 0x5B, 0x1E, 0x39, 0x07, 0x72
};

} // namespace micant::crypto::boot_ed25519
