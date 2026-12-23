// ============================================================================
// MicaNT: Sovereign Freestanding Kernel W^X, Read-Only IDT,
//         KUSER_SHARED_DATA (0x7FFE0000) & Hardware ChaCha20 CSPRNG
// (include/micant/km/hal/kernel_sec_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 security enforcement module
//   compiled directly into ntoskrnl.exe:
//     - Ingests MicaBootSecurityBlock from BOOTX64.EFI handover (KASLR slide,
//       FIPS 180-4 SHA-256 kernel measurement, hardware entropy, SecureBoot, SMBIOS)
//     - Enforces hardware x86-64 W^X page permissions across ntoskrnl.exe itself:
//         .text           -> R-X   (P=1, W=0, NX=0, U=0)
//         PE hdrs/.rdata  -> R--NX (P=1, W=0, NX=1, U=0)
//         .data/.bss      -> RW-NX (P=1, W=1, NX=1, U=0)
//     - Locks the 4 KiB page-aligned 64-bit IDT strictly Read-Only + NX under CR0.WP
//     - Maps canonical Windows NT KUSER_SHARED_DATA at 0x00000000'7FFE0000
//       Read-Only + NX (U=1, W=0, NX=1) while revoking U=1 across all other
//       PML4[0] identity pages, with lock-free 100 Hz KSYSTEM_TIME seqlock ticks
//     - RFC 8439 ChaCha20 IRQ-spinlock CSPRNG seeded from UEFI hardware entropy
//       + live RDRAND + HPET + CMOS RTC FILETIME + RDTSC (NtGenRandom 0xB4)
//     - Zero dynamic PFN consumption (uses dedicated static page-table split pool)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/boot_hal_sec.hpp"
#include "micant/km/hal/cpu.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::sec_baremetal {

// Dedicated static 4 KiB page-table pool for boot-time 1 GiB / 2 MiB splits
// (64 x 4 KiB = 256 KiB in .bss -> 0 dynamic PFN consumption, invariant FreePFN!)
alignas(4096) inline uint64_t s_bootSecPts[64][512]{};

// Canonical Windows NT KUSER_SHARED_DATA backing page (written in Ring 0 via .bss VA,
// mapped Read-Only + NX at VA 0x00000000'7FFE0000 for all Ring-3 isolated CR3 processes!)
alignas(4096) inline micant::abi::MicaKUserSharedData64 s_kuserSharedData{};

// ============================================================================
// 1. Clean-Room RFC 8439 ChaCha20 Hardware-Seeded CSPRNG
// ============================================================================
class BareMetalCsprng {
private:
    uint32_t m_key[8]{};
    uint32_t m_nonce[3]{};
    uint32_t m_counter{1};
    uint32_t m_bytesGenerated{0};
    bool     m_seeded{false};
    volatile uint32_t m_lock{0};

    uint64_t lockIrqSave() noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static inline uint32_t rotl32(uint32_t v, unsigned n) noexcept {
        return (v << n) | (v >> (32u - n));
    }

    static inline void quarterRound(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) noexcept {
        a += b; d ^= a; d = rotl32(d, 16);
        c += d; b ^= c; b = rotl32(b, 12);
        a += b; d ^= a; d = rotl32(d, 8);
        c += d; b ^= c; b = rotl32(b, 7);
    }

    void generateBlock(uint8_t out[64]) noexcept {
        uint32_t st[16] = {
            0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u, // "expand 32-byte k"
            m_key[0], m_key[1], m_key[2], m_key[3],
            m_key[4], m_key[5], m_key[6], m_key[7],
            m_counter++, m_nonce[0], m_nonce[1], m_nonce[2]
        };
        uint32_t w[16];
        for (int i = 0; i < 16; ++i) w[i] = st[i];
        for (int r = 0; r < 10; ++r) {
            quarterRound(w[0], w[4], w[8],  w[12]);
            quarterRound(w[1], w[5], w[9],  w[13]);
            quarterRound(w[2], w[6], w[10], w[14]);
            quarterRound(w[3], w[7], w[11], w[15]);
            quarterRound(w[0], w[5], w[10], w[15]);
            quarterRound(w[1], w[6], w[11], w[12]);
            quarterRound(w[2], w[7], w[8],  w[13]);
            quarterRound(w[3], w[4], w[9],  w[14]);
        }
        for (int i = 0; i < 16; ++i) {
            uint32_t v = w[i] + st[i];
            out[i * 4 + 0] = static_cast<uint8_t>(v & 0xFFu);
            out[i * 4 + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
            out[i * 4 + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
            out[i * 4 + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        }
    }

    static inline uint64_t readTscRaw() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | lo;
#else
        return 0x123456789ABCDEF0ULL;
#endif
    }

public:
    void seed(const uint8_t bootSeed[32], uint64_t hpetVal, uint64_t rtcFileTime) noexcept {
        uint64_t flags = lockIrqSave();
        for (int i = 0; i < 8; ++i) {
            uint32_t w = 0;
            if (bootSeed) {
                std::memcpy(&w, bootSeed + i * 4, 4);
            }
            m_key[i] ^= w ^ (0x9E3779B9u * static_cast<uint32_t>(i + 1));
        }
        uint64_t tsc = readTscRaw();
        uint64_t hw0 = 0, hw1 = 0;
        (void)micant::cpu::tryHardwareRand64(hw0);
        (void)micant::cpu::tryHardwareRand64(hw1);

        m_key[0] ^= static_cast<uint32_t>(hpetVal);
        m_key[1] ^= static_cast<uint32_t>(hpetVal >> 32);
        m_key[2] ^= static_cast<uint32_t>(rtcFileTime);
        m_key[3] ^= static_cast<uint32_t>(rtcFileTime >> 32);
        m_key[4] ^= static_cast<uint32_t>(tsc);
        m_key[5] ^= static_cast<uint32_t>(tsc >> 32);
        m_key[6] ^= static_cast<uint32_t>(hw0 ^ hw1);
        m_key[7] ^= static_cast<uint32_t>((hw0 >> 32) ^ (hw1 >> 32));
        m_nonce[0] = static_cast<uint32_t>(tsc ^ hpetVal);
        m_nonce[1] = static_cast<uint32_t>((tsc >> 32) ^ hw0);
        m_nonce[2] = static_cast<uint32_t>(rtcFileTime ^ hw1);
        m_counter = 1;
        // Stir initial key with one ChaCha20 block
        uint8_t mix[64]{};
        generateBlock(mix);
        for (int i = 0; i < 8; ++i) {
            uint32_t w = 0;
            std::memcpy(&w, mix + i * 4, 4);
            m_key[i] ^= w;
        }
        m_seeded = true;
        unlockIrqRestore(flags);
    }

    bool fillRandom(uint8_t* dst, size_t len) noexcept {
        if (!dst || len == 0) return false;
        uint64_t flags = lockIrqSave();
        if (!m_seeded) {
            uint8_t z[32]{};
            unlockIrqRestore(flags);
            seed(z, 0xA5A5A5A5ULL, 0x5A5A5A5AULL);
            flags = lockIrqSave();
        }
        // Re-mix live hardware RDRAND + RDTSC entropy before generating bytes
        uint64_t hw = 0;
        if (micant::cpu::tryHardwareRand64(hw)) {
            m_key[0] ^= static_cast<uint32_t>(hw);
            m_key[1] ^= static_cast<uint32_t>(hw >> 32);
        }
        uint64_t tsc = readTscRaw();
        m_nonce[0] ^= static_cast<uint32_t>(tsc);
        m_nonce[1] ^= static_cast<uint32_t>(tsc >> 32);

        size_t pos = 0;
        uint8_t blk[64]{};
        while (pos < len) {
            generateBlock(blk);
            size_t chunk = (len - pos < 64) ? (len - pos) : 64;
            std::memcpy(dst + pos, blk, chunk);
            pos += chunk;
        }
        // Fast key erasure (forward secrecy): overwrite key with next keystream block
        generateBlock(blk);
        for (int i = 0; i < 8; ++i) {
            std::memcpy(&m_key[i], blk + i * 4, 4);
        }
        m_bytesGenerated += static_cast<uint32_t>(len);
        unlockIrqRestore(flags);
        return true;
    }

    [[nodiscard]] uint32_t getBytesGenerated() const noexcept {
        return __atomic_load_n(&m_bytesGenerated, __ATOMIC_RELAXED);
    }
};

// ============================================================================
// 2. Kernel W^X, Read-Only IDT & KUSER_SHARED_DATA Manager
// ============================================================================
class BareMetalKernelSec {
private:
    micant::abi::MicaBootSecurityBlock m_bootSec{};
    bool     m_bootSecValid{false};
    size_t   m_staticPtUsed{0};

    bool     m_kernelWxActive{false};
    uint32_t m_kernelCodePagesRx{0};
    uint32_t m_kernelRoPagesRNx{0};
    uint32_t m_kernelDataPagesRwNx{0};

    bool     m_idtReadOnlyLocked{false};
    uint64_t m_idtBaseVa{0};
    uint64_t m_idtPteRaw{0};

    bool     m_gdtReadOnlyLocked{false};
    uint64_t m_gdtBaseVa{0};
    uint64_t m_gdtPteRaw{0};

    bool     m_kuserSharedMapped{false};
    uint64_t m_kuserSharedPteRaw{0};
    uint64_t m_bootFileTime100ns{0};

    // Milestone 44: High-Half startup capture, Boot Stack Guard verification & Live Post-Boot UEFI RT GetTime
    uint64_t m_kernelActualRip{0};
    uint64_t m_kernelActualRsp{0};
    bool     m_bootStackGuardActive{false};
    bool     m_uefiPostBootGetTimeOk{false};
    uint16_t m_uefiRuntimeYear{0};
    uint8_t  m_uefiRuntimeMonth{0};
    uint8_t  m_uefiRuntimeDay{0};

    // Milestone 52: Multi-Entry BCD + Measured-Boot PCR0-8 Chain & Live KPP Watchdog
    micant::abi::MicaBootScaleExtension m_bootScaleExt{};
    bool     m_bootScaleValid{false};
    bool     m_pcr8ChainVerified{false};

    bool     m_kppInitialized{false};
    uint32_t m_kppBaselineCount{0};
    uint32_t m_kppSweepCount{0};
    bool     m_kppAllBaselinesIntact{false};
    bool     m_kppLastSweepOk{false};
    uint32_t m_kppTamperDetections{0};
    uint64_t m_kppTextVa{0};
    size_t   m_kppTextLen{0};
    size_t   m_kppGdtLen{0};
    uint8_t  m_kppTextHash[32]{};
    uint8_t  m_kppIdtHash[32]{};
    uint8_t  m_kppGdtHash[32]{};
    uint8_t  m_kppMsrHash[32]{};

    BareMetalCsprng m_csprng{};

    // Clean-room freestanding FIPS 180-4 SHA-256 for Ring-0 PCR8 verification & KPP Watchdog
    struct KppSha256 {
        uint32_t h[8];
        uint8_t  buf[64];
        size_t   bufLen;
        uint64_t totalBits;

        static inline uint32_t rotr(uint32_t x, unsigned n) noexcept {
            return (x >> n) | (x << (32u - n));
        }

        void init() noexcept {
            h[0] = 0x6A09E667u; h[1] = 0xBB67AE85u; h[2] = 0x3C6EF372u; h[3] = 0xA54FF53Au;
            h[4] = 0x510E527Fu; h[5] = 0x9B05688Cu; h[6] = 0x1F83D9ABu; h[7] = 0x5BE0CD19u;
            bufLen = 0;
            totalBits = 0;
        }

        void compress(const uint8_t blk[64]) noexcept {
            static constexpr uint32_t K[64] = {
                0x428A2F98u,0x71374491u,0xB5C0FBCFu,0xE9B5DBA5u,0x3956C25Bu,0x59F111F1u,0x923F82A4u,0xAB1C5ED5u,
                0xD807AA98u,0x12835B01u,0x243185BEu,0x550C7DC3u,0x72BE5D74u,0x80DEB1FEu,0x9BDC06A7u,0xC19BF174u,
                0xE49B69C1u,0xEFBE4786u,0x0FC19DC6u,0x240CA1CCu,0x2DE92C6Fu,0x4A7484AAu,0x5CB0A9DCu,0x76F988DAu,
                0x983E5152u,0xA831C66Du,0xB00327C8u,0xBF597FC7u,0xC6E00BF3u,0xD5A79147u,0x06CA6351u,0x14292967u,
                0x27B70A85u,0x2E1B2138u,0x4D2C6DFCu,0x53380D13u,0x650A7354u,0x766A0ABBu,0x81C2C92Eu,0x92722C85u,
                0xA2BFE8A1u,0xA81A664Bu,0xC24B8B70u,0xC76C51A3u,0xD192E819u,0xD6990624u,0xF40E3585u,0x106AA070u,
                0x19A4C116u,0x1E376C08u,0x2748774Cu,0x34B0BCB5u,0x391C0CB3u,0x4ED8AA4Au,0x5B9CCA4Fu,0x682E6FF3u,
                0x748F82EEu,0x78A5636Fu,0x84C87814u,0x8CC70208u,0x90BEFFFAu,0xA4506CEBu,0xBEF9A3F7u,0xC67178F2u
            };
            uint32_t w[64];
            for (int i = 0; i < 16; ++i) {
                w[i] = (static_cast<uint32_t>(blk[i * 4 + 0]) << 24) |
                       (static_cast<uint32_t>(blk[i * 4 + 1]) << 16) |
                       (static_cast<uint32_t>(blk[i * 4 + 2]) << 8)  |
                       (static_cast<uint32_t>(blk[i * 4 + 3]));
            }
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                uint32_t ch = (e & f) ^ ((~e) & g);
                uint32_t t1 = hh + S1 + ch + K[i] + w[i];
                uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t t2 = S0 + maj;
                hh = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d;
            h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }

        void update(const uint8_t* data, size_t len) noexcept {
            for (size_t i = 0; i < len; ++i) {
                buf[bufLen++] = data[i];
                totalBits += 8ULL;
                if (bufLen == 64u) {
                    compress(buf);
                    bufLen = 0;
                }
            }
        }

        void final(uint8_t out[32]) noexcept {
            uint64_t bits = totalBits;
            uint8_t pad = 0x80u;
            update(&pad, 1);
            uint8_t zero = 0u;
            while (bufLen != 56u) update(&zero, 1);
            uint8_t lenBe[8];
            for (int i = 0; i < 8; ++i) lenBe[i] = static_cast<uint8_t>((bits >> (56 - i * 8)) & 0xFFu);
            update(lenBe, 8);
            for (int i = 0; i < 8; ++i) {
                out[i * 4 + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
                out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
                out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8)  & 0xFFu);
                out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
            }
        }

        static void hashBuffer(const void* data, size_t len, uint8_t out[32]) noexcept {
            KppSha256 ctx;
            ctx.init();
            if (data && len > 0) ctx.update(reinterpret_cast<const uint8_t*>(data), len);
            ctx.final(out);
        }
    };

    static inline uint64_t digestPrefix64(const uint8_t d[32]) noexcept {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(d[i]);
        return v;
    }

    static inline uint64_t readMsrRaw(uint32_t msr) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
        return (static_cast<uint64_t>(hi) << 32) | lo;
#else
        (void)msr;
        return 0ULL;
#endif
    }

    static inline void captureArchMsrTuple(uint64_t outMsrs[4]) noexcept {
        outMsrs[0] = readMsrRaw(0xC0000081u); // IA32_STAR
        outMsrs[1] = readMsrRaw(0xC0000082u); // IA32_LSTAR
        outMsrs[2] = readMsrRaw(0xC0000084u); // IA32_FMASK
        outMsrs[3] = readMsrRaw(0xC0000080u); // IA32_EFER
    }

    static inline uint64_t toPhys(uint64_t va) noexcept {
        if ((va & 0xFFFFFF8000000000ULL) == 0xFFFFF80000000000ULL) {
            return va & 0x0000007FFFFFFFFFULL;
        }
        return va;
    }

    struct Cr0WpTempDisable {
        uint64_t savedFlags{0};
        uint64_t savedCr0{0};
        Cr0WpTempDisable() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(savedFlags) :: "memory");
            __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
            if (savedCr0 & (1ULL << 16)) {
                uint64_t wpOff = savedCr0 & ~(1ULL << 16);
                __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
            }
#endif
        }
        ~Cr0WpTempDisable() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (savedCr0 & (1ULL << 16)) {
                __asm__ __volatile__("mov %0, %%cr0" : : "r"(savedCr0) : "memory");
            }
            if (savedFlags & 0x200ULL) {
                __asm__ __volatile__("sti" ::: "memory");
            }
#endif
        }
    };

    uint64_t* allocStaticPtPage() noexcept {
        if (m_staticPtUsed >= 64) return nullptr;
        uint64_t* pt = s_bootSecPts[m_staticPtUsed++];
        std::memset(pt, 0, 4096);
        return pt;
    }

    /**
     * @brief Walk PML4 -> PDPT -> PD -> PT for `va`, splitting 1 GiB / 2 MiB large pages
     *        using the zero-PFN static boot page-table pool. Caller MUST hold Cr0WpTempDisable!
     */
    uint64_t* ensure4KbPteSlot(uint64_t cr3Phys, uint64_t va) noexcept {
        using namespace micant::km::mm_baremetal;
        if (cr3Phys == 0) return nullptr;
        uint64_t pml4Idx = (va >> 39) & 0x1FFULL;
        uint64_t pdptIdx = (va >> 30) & 0x1FFULL;
        uint64_t pdIdx   = (va >> 21) & 0x1FFULL;
        uint64_t ptIdx   = (va >> 12) & 0x1FFULL;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return nullptr;
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) return nullptr;

        if (pdpt[pdptIdx] & PTE_LARGE_PAGE) {
            uint64_t* newPd = allocStaticPtPage();
            if (!newPd) return nullptr;
            uint64_t orig = pdpt[pdptIdx];
            uint64_t base1Gb = orig & 0x000FFFFFC0000000ULL;
            uint64_t lowFlags = orig & 0x7FULL;
            uint64_t nxFlag = orig & PTE_NO_EXECUTE;
            for (uint64_t i = 0; i < 512; ++i) {
                newPd[i] = (base1Gb + (i * 0x200000ULL)) | lowFlags | nxFlag | PTE_LARGE_PAGE;
            }
            uint64_t parentFlags = PTE_PRESENT | PTE_WRITABLE | (orig & PTE_USER);
            pdpt[pdptIdx] = (toPhys(reinterpret_cast<uint64_t>(newPd)) & PTE_PHYS_MASK) | parentFlags;
        }

        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT)) return nullptr;

        if (pd[pdIdx] & PTE_LARGE_PAGE) {
            uint64_t* newPt = allocStaticPtPage();
            if (!newPt) return nullptr;
            uint64_t orig = pd[pdIdx];
            uint64_t base2Mb = orig & 0x000FFFFFFFE00000ULL;
            uint64_t lowFlags = orig & 0x7FULL;
            uint64_t nxFlag = orig & PTE_NO_EXECUTE;
            for (uint64_t i = 0; i < 512; ++i) {
                newPt[i] = (base2Mb + (i * 0x1000ULL)) | lowFlags | nxFlag;
            }
            uint64_t parentFlags = PTE_PRESENT | PTE_WRITABLE | (orig & PTE_USER);
            pd[pdIdx] = (toPhys(reinterpret_cast<uint64_t>(newPt)) & PTE_PHYS_MASK) | parentFlags;
        }

        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
        return &pt[ptIdx];
    }

    static inline void writeKSystemTimeSeqlock(micant::abi::MicaKSystemTime& dst, uint64_t val) noexcept {
        uint32_t lo = static_cast<uint32_t>(val & 0xFFFFFFFFULL);
        int32_t  hi = static_cast<int32_t>((val >> 32) & 0xFFFFFFFFULL);
        dst.high2Time = hi;
        __atomic_thread_fence(__ATOMIC_RELEASE);
        dst.lowPart = lo;
        __atomic_thread_fence(__ATOMIC_RELEASE);
        dst.high1Time = hi;
    }

    static inline void flushLocalTlb() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0; mov %0, %%cr3" : "=&r"(cr3) :: "memory");
#endif
    }

public:
    static BareMetalKernelSec& get() noexcept {
        static BareMetalKernelSec s_instance;
        return s_instance;
    }

    bool ingestBootSecurityBlock(const void* ptr, size_t len) noexcept {
        if (!ptr || len < sizeof(micant::abi::MicaBootSecurityBlock)) return false;
        micant::abi::MicaBootSecurityBlock blk{};
        std::memcpy(&blk, ptr, sizeof(blk));
        if (blk.magic != micant::abi::MICA_BOOT_SEC_MAGIC) return false;
        m_bootSec = blk;
        m_bootSecValid = true;
        return true;
    }

    /**
     * @brief Enforce strict x86-64 W^X page-table permissions across ntoskrnl.exe itself.
     *        Every kernel page has U=0 (Supervisor-Only); no page is both Writable and Executable.
     */
    bool applyKernelImageWxProtection(uint64_t cr3Phys) noexcept {
        using namespace micant::km::mm_baremetal;
        if (cr3Phys == 0 || !m_bootSecValid || m_bootSec.kernelImageBase == 0) return false;

        uint64_t base = m_bootSec.kernelImageBase;
        const auto* img = reinterpret_cast<const uint8_t*>(base);
        if (img[0] != 'M' || img[1] != 'Z') return false;

        uint32_t peOff = 0;
        std::memcpy(&peOff, img + 0x3C, sizeof(uint32_t));
        if (peOff < 0x40 || peOff > 0x1000) return false;
        if (img[peOff] != 'P' || img[peOff + 1] != 'E' || img[peOff + 2] != 0 || img[peOff + 3] != 0) return false;

        uint16_t numSections = 0, optSize = 0;
        uint32_t sizeOfImage = 0;
        std::memcpy(&numSections, img + peOff + 6, sizeof(uint16_t));
        std::memcpy(&optSize,     img + peOff + 20, sizeof(uint16_t));
        std::memcpy(&sizeOfImage, img + peOff + 24 + 56, sizeof(uint32_t));
        if (numSections == 0 || numSections > 64 || sizeOfImage < 4096 || sizeOfImage > 64 * 1024 * 1024) {
            return false;
        }

        struct SecDesc { uint32_t rva; uint32_t span; uint32_t ch; };
        SecDesc secs[64]{};
        const uint8_t* secHdrBase = img + peOff + 24 + optSize;
        for (uint16_t s = 0; s < numSections; ++s) {
            const uint8_t* sh = secHdrBase + static_cast<size_t>(s) * 40;
            uint32_t vsz = 0, rva = 0, rsz = 0, ch = 0;
            std::memcpy(&vsz, sh + 8,  sizeof(uint32_t));
            std::memcpy(&rva, sh + 12, sizeof(uint32_t));
            std::memcpy(&rsz, sh + 16, sizeof(uint32_t));
            std::memcpy(&ch,  sh + 36, sizeof(uint32_t));
            secs[s].rva  = rva;
            secs[s].span = (vsz > rsz) ? vsz : rsz;
            secs[s].ch   = ch;
        }

        uint32_t codePages = 0, roPages = 0, dataPages = 0;
        uint64_t totalPages = (static_cast<uint64_t>(sizeOfImage) + 4095ULL) / 4096ULL;
        {
            Cr0WpTempDisable wpGuard;
            for (uint64_t p = 0; p < totalPages; ++p) {
                uint64_t pOffStart = p * 4096ULL;
                uint64_t pOffEnd   = pOffStart + 4096ULL;
                bool isWritable = false;
                bool isExecutable = false;
                for (uint16_t s = 0; s < numSections; ++s) {
                    uint64_t sStart = secs[s].rva;
                    uint64_t sEnd   = sStart + secs[s].span;
                    if (sEnd <= pOffStart || sStart >= pOffEnd) continue;
                    if (secs[s].ch & 0x80000000u) isWritable = true;   // IMAGE_SCN_MEM_WRITE
                    if (secs[s].ch & 0x20000000u) isExecutable = true; // IMAGE_SCN_MEM_EXECUTE
                }
                uint64_t va = base + pOffStart;
                uint64_t* slot = ensure4KbPteSlot(cr3Phys, va);
                if (!slot || (*slot & PTE_PRESENT) == 0) continue;

                uint64_t phys = *slot & PTE_PHYS_MASK;
                uint64_t flags = PTE_PRESENT; // Supervisor-Only (U=0)
                if (isWritable) {
                    flags |= PTE_WRITABLE | PTE_NO_EXECUTE; // Strict W^X: RW- NX
                    dataPages++;
                } else if (isExecutable) {
                    // Strict W^X: R-X (RW=0, NX=0)
                    codePages++;
                } else {
                    flags |= PTE_NO_EXECUTE; // Strict W^X: R-- NX (PE headers, .rdata, .pdata)
                    roPages++;
                }
                *slot = phys | flags;
            }
        }
        flushLocalTlb();

        m_kernelCodePagesRx   = codePages;
        m_kernelRoPagesRNx    = roPages;
        m_kernelDataPagesRwNx = dataPages;
        m_kernelWxActive      = (codePages > 0 && roPages > 0 && dataPages > 0);
        return m_kernelWxActive;
    }

    /**
     * @brief Lock the page-aligned 4 KiB 64-bit IDT page strictly Read-Only + NX (RW=0, U=0, NX=1).
     */
    bool lockIdtReadOnly(uint64_t cr3Phys, uint64_t idtBaseVa) noexcept {
        using namespace micant::km::mm_baremetal;
        if (cr3Phys == 0 || idtBaseVa == 0 || (idtBaseVa & 0xFFFULL) != 0) return false;
        uint64_t lockedPte = 0;
        {
            Cr0WpTempDisable wpGuard;
            uint64_t* slot = ensure4KbPteSlot(cr3Phys, idtBaseVa);
            if (!slot || (*slot & PTE_PRESENT) == 0) return false;
            uint64_t phys = *slot & PTE_PHYS_MASK;
            lockedPte = phys | PTE_PRESENT | PTE_NO_EXECUTE; // RW=0, U=0, NX=1
            *slot = lockedPte;
        }
        flushLocalTlb();
        m_idtBaseVa         = idtBaseVa;
        m_idtPteRaw         = lockedPte;
        m_idtReadOnlyLocked = true;
        return true;
    }

    /**
     * @brief Lock the exclusive page-aligned 4 KiB 64-bit GDT page strictly Read-Only + NX (RW=0, U=0, NX=1).
     *        Must be called AFTER LGDT + LTR so hardware TSS busy-bit update has already completed.
     */
    bool lockGdtReadOnly(uint64_t cr3Phys, uint64_t gdtBaseVa) noexcept {
        using namespace micant::km::mm_baremetal;
        if (cr3Phys == 0 || gdtBaseVa == 0 || (gdtBaseVa & 0xFFFULL) != 0) return false;
        uint64_t lockedPte = 0;
        {
            Cr0WpTempDisable wpGuard;
            uint64_t* slot = ensure4KbPteSlot(cr3Phys, gdtBaseVa);
            if (!slot || (*slot & PTE_PRESENT) == 0) return false;
            uint64_t phys = *slot & PTE_PHYS_MASK;
            lockedPte = phys | PTE_PRESENT | PTE_NO_EXECUTE; // RW=0, U=0, NX=1
            *slot = lockedPte;
        }
        flushLocalTlb();
        m_gdtBaseVa         = gdtBaseVa;
        m_gdtPteRaw         = lockedPte;
        m_gdtReadOnlyLocked = true;
        return true;
    }

    /**
     * @brief Map canonical Windows NT KUSER_SHARED_DATA at 0x00000000'7FFE0000 Read-Only + NX (U=1, W=0, NX=1)
     *        while revoking U=1 across ALL other PML4[0] identity pages!
     */
    bool mapKuserSharedDataReadOnly(
        uint64_t cr3Phys,
        uint64_t qpcFreqHz,
        uint32_t activeCpus,
        uint32_t cpuCaps,
        uint64_t bootFileTime100ns
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        if (cr3Phys == 0) return false;

        // 1. Initialize canonical KUSER_SHARED_DATA fields via Ring-0 writable .bss alias
        std::memset(&s_kuserSharedData, 0, sizeof(s_kuserSharedData));
        s_kuserSharedData.tickCountMultiplier  = 0x0A000000u; // 10 ms << 24
        s_kuserSharedData.ntBuildNumber        = 26100u;
        s_kuserSharedData.ntProductType        = 1u; // NtProductWinNt
        s_kuserSharedData.productTypeIsValid   = 1u;
        s_kuserSharedData.ntMajorVersion       = 10u;
        s_kuserSharedData.ntMinorVersion       = 0u;
        s_kuserSharedData.activeProcessorCount = activeCpus ? activeCpus : 1u;
        s_kuserSharedData.qpcFrequency         = qpcFreqHz;

        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_COMPARE_EXCHANGE_DOUBLE] = 1u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_MMX_AVAILABLE]           = 1u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_XMMI_AVAILABLE]          = 1u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_RDTSC_AVAILABLE]         = 1u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_XMMI64_AVAILABLE]        =
            (cpuCaps & micant::abi::MICA_CPUCAP_SSE2) ? 1u : 0u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_NX_ENABLED]              =
            (cpuCaps & micant::abi::MICA_CPUCAP_NX) ? 1u : 0u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_SSE3_AVAILABLE]          = 1u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_COMPARE_EXCHANGE128]     = 1u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_FASTFAIL_AVAILABLE]      = 1u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_RDRAND_AVAILABLE]        =
            (cpuCaps & micant::abi::MICA_CPUCAP_RDRAND) ? 1u : 0u;
        s_kuserSharedData.processorFeatures[micant::abi::MICA_PF_RDTSCP_AVAILABLE]        =
            (cpuCaps & micant::abi::MICA_CPUCAP_RDTSCP) ? 1u : 0u;

        m_bootFileTime100ns = bootFileTime100ns;
        writeKSystemTimeSeqlock(s_kuserSharedData.systemTime, m_bootFileTime100ns);
        writeKSystemTimeSeqlock(s_kuserSharedData.interruptTime, 0ULL);
        writeKSystemTimeSeqlock(s_kuserSharedData.tickCount, 0ULL);
        s_kuserSharedData.tickCountLowDeprecated = 0u;
        s_kuserSharedData.tickCountQuad          = 0ULL;

        uint64_t kusdVa = reinterpret_cast<uint64_t>(&s_kuserSharedData);
        uint64_t kusdPhys = BareMetalPaging::getPhysicalAddress(cr3Phys, kusdVa);
        if (kusdPhys == 0) kusdPhys = toPhys(kusdVa);

        constexpr uint64_t targetVa = micant::abi::MICA_KUSER_SHARED_DATA_VA; // 0x00000000'7FFE0000
        constexpr uint64_t kPml4Idx = (targetVa >> 39) & 0x1FFULL; // 0
        constexpr uint64_t kPdptIdx = (targetVa >> 30) & 0x1FFULL; // 1
        constexpr uint64_t kPdIdx   = (targetVa >> 21) & 0x1FFULL; // 511
        constexpr uint64_t kPtIdx   = (targetVa >> 12) & 0x1FFULL; // 480

        uint64_t finalPte = 0;
        {
            Cr0WpTempDisable wpGuard;
            uint64_t* slot = ensure4KbPteSlot(cr3Phys, targetVa);
            if (!slot) return false;

            auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
            pml4[kPml4Idx] |= PTE_USER;
            auto* pdpt = reinterpret_cast<uint64_t*>(pml4[kPml4Idx] & PTE_PHYS_MASK);
            for (size_t i = 0; i < 512; ++i) {
                if (!(pdpt[i] & PTE_PRESENT)) continue;
                if (i == kPdptIdx) pdpt[i] |= PTE_USER;
                else               pdpt[i] &= ~PTE_USER;
            }
            auto* pd = reinterpret_cast<uint64_t*>(pdpt[kPdptIdx] & PTE_PHYS_MASK);
            for (size_t j = 0; j < 512; ++j) {
                if (!(pd[j] & PTE_PRESENT)) continue;
                if (j == kPdIdx) pd[j] |= PTE_USER;
                else             pd[j] &= ~PTE_USER;
            }
            auto* pt = reinterpret_cast<uint64_t*>(pd[kPdIdx] & PTE_PHYS_MASK);
            for (size_t k = 0; k < 512; ++k) {
                if (k == kPtIdx) {
                    finalPte = (kusdPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_USER | PTE_NO_EXECUTE; // U=1, W=0, NX=1
                    pt[k] = finalPte;
                } else if (pt[k] & PTE_PRESENT) {
                    pt[k] &= ~PTE_USER;
                }
            }
        }
        flushLocalTlb();
        m_kuserSharedPteRaw = finalPte;
        m_kuserSharedMapped = true;
        return true;
    }

    /**
     * @brief Lock-free 100 Hz KUSER_SHARED_DATA seqlock update (called from KiClockPreemptHandler).
     */
    void updateKuserSharedDataTick(uint64_t nowMsSinceBoot) noexcept {
        if (!m_kuserSharedMapped) return;
        uint64_t delta100ns = nowMsSinceBoot * 10000ULL;
        s_kuserSharedData.tickCountLowDeprecated = static_cast<uint32_t>(nowMsSinceBoot & 0xFFFFFFFFULL);
        s_kuserSharedData.tickCountQuad          = nowMsSinceBoot;
        writeKSystemTimeSeqlock(s_kuserSharedData.tickCount, nowMsSinceBoot);
        writeKSystemTimeSeqlock(s_kuserSharedData.interruptTime, delta100ns);
        writeKSystemTimeSeqlock(s_kuserSharedData.systemTime, m_bootFileTime100ns + delta100ns);
    }

    void seedCsprng(uint64_t hpetVal, uint64_t rtcFileTime) noexcept {
        m_csprng.seed(m_bootSecValid ? m_bootSec.bootEntropySeed : nullptr, hpetVal, rtcFileTime);
    }

    bool generateRandomBytes(uint8_t* dst, size_t len) noexcept {
        return m_csprng.fillRandom(dst, len);
    }

    void recordStartupRegisters(uint64_t actualRip, uint64_t actualRsp) noexcept {
        m_kernelActualRip = actualRip;
        m_kernelActualRsp = actualRsp;
    }

    bool verifyBootStackGuard(uint64_t cr3Phys) noexcept {
        using namespace micant::km::mm_baremetal;
        if (cr3Phys == 0 || !m_bootSecValid || m_bootSec.bootStackGuardVa == 0) {
            m_bootStackGuardActive = false;
            return false;
        }
        uint64_t rawPte = BareMetalPaging::getRawPte(cr3Phys, m_bootSec.bootStackGuardVa);
        m_bootStackGuardActive = ((rawPte & PTE_PRESENT) == 0ULL);
        return m_bootStackGuardActive;
    }

    void recordUefiRuntimeGetTime(bool ok, uint16_t year, uint8_t month, uint8_t day) noexcept {
        m_uefiPostBootGetTimeOk = ok;
        m_uefiRuntimeYear       = year;
        m_uefiRuntimeMonth      = month;
        m_uefiRuntimeDay        = day;
    }

    /**
     * @brief Milestone 52: Ingest MicaBootScaleExtension (multi-entry BCD + SHA-256 PCR0-8 chain)
     *        from BOOTX64.EFI handover and independently cryptographically verify PCR[8] in Ring 0.
     */
    bool ingestBootScaleExtension(const void* ptr, size_t len) noexcept {
        if (!ptr || len < sizeof(micant::abi::MicaBootScaleExtension)) return false;
        micant::abi::MicaBootScaleExtension ext{};
        std::memcpy(&ext, ptr, sizeof(ext));
        if (ext.magic != micant::abi::MICA_BOOT_SCALE_EXT_MAGIC) return false;
        m_bootScaleExt = ext;
        m_bootScaleValid = true;
        m_pcr8ChainVerified = false;
        if (m_bootSecValid && ((ext.pcrValidMask & (1u << 8)) != 0u)) {
            uint8_t combined[64]{};
            // PCR[8] starts at 0^32 and was extended with ntoskrnl.exe SHA-256 digest
            std::memcpy(combined + 32, m_bootSec.ntoskrnlSha256, 32);
            uint8_t expected[32]{};
            KppSha256::hashBuffer(combined, sizeof(combined), expected);
            bool eq = true;
            for (int i = 0; i < 32; ++i) {
                if (expected[i] != ext.pcrBank[8][i]) { eq = false; break; }
            }
            m_pcr8ChainVerified = eq;
        }
        return true;
    }

    /**
     * @brief Milestone 52: Capture golden FIPS 180-4 SHA-256 baselines for Live Kernel Patch
     *        Protection (KPP / PatchGuard) over ntoskrnl.exe .text, Read-Only IDT, Read-Only GDT,
     *        and architectural SYSCALL/EFER MSRs.
     */
    bool initializeKppBaselines(size_t gdtSizeBytes = 128u) noexcept {
        m_kppInitialized = false;
        m_kppBaselineCount = 0;
        m_kppAllBaselinesIntact = false;
        m_kppLastSweepOk = false;

        // 1. Locate ntoskrnl.exe primary executable .text section (up to 256 KiB)
        if (m_bootSecValid && m_bootSec.kernelImageBase != 0ULL) {
            const auto* img = reinterpret_cast<const uint8_t*>(m_bootSec.kernelImageBase);
            if (img[0] == 'M' && img[1] == 'Z') {
                uint32_t peOff = 0;
                std::memcpy(&peOff, img + 0x3C, sizeof(uint32_t));
                if (peOff >= 0x40 && peOff <= 0x1000 && img[peOff] == 'P' && img[peOff + 1] == 'E') {
                    uint16_t numSecs = 0, optSize = 0;
                    std::memcpy(&numSecs, img + peOff + 6, sizeof(uint16_t));
                    std::memcpy(&optSize, img + peOff + 20, sizeof(uint16_t));
                    const uint8_t* shBase = img + peOff + 24 + optSize;
                    for (uint16_t s = 0; s < numSecs && s < 64u; ++s) {
                        const uint8_t* sh = shBase + static_cast<size_t>(s) * 40u;
                        uint32_t vsz = 0, rva = 0, ch = 0;
                        std::memcpy(&vsz, sh + 8,  sizeof(uint32_t));
                        std::memcpy(&rva, sh + 12, sizeof(uint32_t));
                        std::memcpy(&ch,  sh + 36, sizeof(uint32_t));
                        if ((ch & 0x20000000u) != 0u && vsz >= 4096u) {
                            m_kppTextVa  = m_bootSec.kernelImageBase + rva;
                            m_kppTextLen = (vsz > 262144u) ? 262144u : static_cast<size_t>(vsz);
                            KppSha256::hashBuffer(reinterpret_cast<const void*>(m_kppTextVa), m_kppTextLen, m_kppTextHash);
                            m_kppBaselineCount++;
                            break;
                        }
                    }
                }
            }
        }

        // 2. Hash locked 4 KiB 64-bit IDT
        if (m_idtBaseVa != 0ULL) {
            KppSha256::hashBuffer(reinterpret_cast<const void*>(m_idtBaseVa), 4096u, m_kppIdtHash);
            m_kppBaselineCount++;
        }

        // 3. Hash locked GDT descriptor table
        if (m_gdtBaseVa != 0ULL && gdtSizeBytes >= 48u && gdtSizeBytes <= 4096u) {
            m_kppGdtLen = gdtSizeBytes;
            KppSha256::hashBuffer(reinterpret_cast<const void*>(m_gdtBaseVa), m_kppGdtLen, m_kppGdtHash);
            m_kppBaselineCount++;
        }

        // 4. Hash architectural SYSCALL/EFER MSRs (STAR, LSTAR, FMASK, EFER)
        uint64_t msrs[4]{};
        captureArchMsrTuple(msrs);
        KppSha256::hashBuffer(msrs, sizeof(msrs), m_kppMsrHash);
        m_kppBaselineCount++;

        m_kppInitialized = (m_kppBaselineCount == 4u);
        m_kppAllBaselinesIntact = m_kppInitialized;
        m_kppLastSweepOk = m_kppInitialized;
        return m_kppInitialized;
    }

    /**
     * @brief Live KPP cryptographic integrity sweep over all 4 Ring-0 baselines.
     *        When runTamperSelfTest == true, proves 1-bit tamper detection on a safe
     *        local copy of the IDT without ever mutating live Ring-0 structures.
     */
    bool verifyKppIntegrity(bool runTamperSelfTest = false) noexcept {
        if (!m_kppInitialized) return false;
        uint8_t curText[32]{}, curIdt[32]{}, curGdt[32]{}, curMsr[32]{};
        bool intact = true;

        if (m_kppTextVa != 0ULL && m_kppTextLen > 0u) {
            KppSha256::hashBuffer(reinterpret_cast<const void*>(m_kppTextVa), m_kppTextLen, curText);
            for (int i = 0; i < 32; ++i) if (curText[i] != m_kppTextHash[i]) { intact = false; break; }
        } else {
            intact = false;
        }

        if (m_idtBaseVa != 0ULL) {
            KppSha256::hashBuffer(reinterpret_cast<const void*>(m_idtBaseVa), 4096u, curIdt);
            for (int i = 0; i < 32; ++i) if (curIdt[i] != m_kppIdtHash[i]) { intact = false; break; }
        } else {
            intact = false;
        }

        if (m_gdtBaseVa != 0ULL && m_kppGdtLen > 0u) {
            KppSha256::hashBuffer(reinterpret_cast<const void*>(m_gdtBaseVa), m_kppGdtLen, curGdt);
            for (int i = 0; i < 32; ++i) if (curGdt[i] != m_kppGdtHash[i]) { intact = false; break; }
        } else {
            intact = false;
        }

        uint64_t msrs[4]{};
        captureArchMsrTuple(msrs);
        KppSha256::hashBuffer(msrs, sizeof(msrs), curMsr);
        for (int i = 0; i < 32; ++i) if (curMsr[i] != m_kppMsrHash[i]) { intact = false; break; }

        if (runTamperSelfTest && m_idtBaseVa != 0ULL) {
            static uint8_t s_idtSelfTestCopy[4096]{};
            std::memcpy(s_idtSelfTestCopy, reinterpret_cast<const void*>(m_idtBaseVa), 4096u);
            s_idtSelfTestCopy[224] ^= 0x01u; // Flip 1 bit in local copy of IDT vector 0x0E (#PF)
            uint8_t tamperedHash[32]{};
            KppSha256::hashBuffer(s_idtSelfTestCopy, 4096u, tamperedHash);
            bool mismatchDetected = false;
            for (int i = 0; i < 32; ++i) {
                if (tamperedHash[i] != m_kppIdtHash[i]) { mismatchDetected = true; break; }
            }
            if (mismatchDetected) {
                __atomic_fetch_add(&m_kppTamperDetections, 1u, __ATOMIC_RELAXED);
            }
        }

        __atomic_fetch_add(&m_kppSweepCount, 1u, __ATOMIC_RELAXED);
        m_kppLastSweepOk = intact;
        m_kppAllBaselinesIntact = intact;
        return intact;
    }

    [[nodiscard]] bool isBootScaleValid() const noexcept { return m_bootScaleValid; }
    [[nodiscard]] bool isPcr8ChainVerified() const noexcept { return m_pcr8ChainVerified; }
    [[nodiscard]] const micant::abi::MicaBootScaleExtension& getBootScaleExt() const noexcept { return m_bootScaleExt; }
    [[nodiscard]] bool isKppInitialized() const noexcept { return m_kppInitialized; }
    [[nodiscard]] uint32_t getKppBaselineCount() const noexcept { return m_kppBaselineCount; }
    [[nodiscard]] uint32_t getKppSweepCount() const noexcept { return __atomic_load_n(&m_kppSweepCount, __ATOMIC_RELAXED); }
    [[nodiscard]] bool isKppAllBaselinesIntact() const noexcept { return m_kppAllBaselinesIntact; }
    [[nodiscard]] bool isKppLastSweepOk() const noexcept { return m_kppLastSweepOk; }
    [[nodiscard]] uint32_t getKppTamperDetections() const noexcept { return __atomic_load_n(&m_kppTamperDetections, __ATOMIC_RELAXED); }
    [[nodiscard]] uint64_t getKppTextHashPrefix() const noexcept { return digestPrefix64(m_kppTextHash); }
    [[nodiscard]] uint64_t getKppIdtHashPrefix() const noexcept { return digestPrefix64(m_kppIdtHash); }
    [[nodiscard]] uint64_t getKppGdtHashPrefix() const noexcept { return digestPrefix64(m_kppGdtHash); }
    [[nodiscard]] uint64_t getKppMsrHashPrefix() const noexcept { return digestPrefix64(m_kppMsrHash); }

    [[nodiscard]] bool isBootSecValid() const noexcept { return m_bootSecValid; }
    [[nodiscard]] const micant::abi::MicaBootSecurityBlock& getBootSec() const noexcept { return m_bootSec; }
    [[nodiscard]] bool isKernelWxActive() const noexcept { return m_kernelWxActive; }
    [[nodiscard]] uint32_t getKernelCodePagesRx() const noexcept { return m_kernelCodePagesRx; }
    [[nodiscard]] uint32_t getKernelRoPagesRNx() const noexcept { return m_kernelRoPagesRNx; }
    [[nodiscard]] uint32_t getKernelDataPagesRwNx() const noexcept { return m_kernelDataPagesRwNx; }
    [[nodiscard]] bool isIdtReadOnlyLocked() const noexcept { return m_idtReadOnlyLocked; }
    [[nodiscard]] uint64_t getIdtBaseVa() const noexcept { return m_idtBaseVa; }
    [[nodiscard]] uint64_t getIdtPteRaw() const noexcept { return m_idtPteRaw; }
    [[nodiscard]] bool isGdtReadOnlyLocked() const noexcept { return m_gdtReadOnlyLocked; }
    [[nodiscard]] uint64_t getGdtBaseVa() const noexcept { return m_gdtBaseVa; }
    [[nodiscard]] uint64_t getGdtPteRaw() const noexcept { return m_gdtPteRaw; }
    [[nodiscard]] bool isKuserSharedMapped() const noexcept { return m_kuserSharedMapped; }
    [[nodiscard]] uint64_t getKuserSharedPteRaw() const noexcept { return m_kuserSharedPteRaw; }
    [[nodiscard]] uint32_t getCsprngBytesGenerated() const noexcept { return m_csprng.getBytesGenerated(); }
    [[nodiscard]] uint64_t getKernelActualRip() const noexcept { return m_kernelActualRip; }
    [[nodiscard]] uint64_t getKernelActualRsp() const noexcept { return m_kernelActualRsp; }
    [[nodiscard]] bool isBootStackGuardActive() const noexcept { return m_bootStackGuardActive; }
    [[nodiscard]] bool isUefiPostBootGetTimeOk() const noexcept { return m_uefiPostBootGetTimeOk; }
    [[nodiscard]] uint16_t getUefiRuntimeYear() const noexcept { return m_uefiRuntimeYear; }
    [[nodiscard]] uint8_t  getUefiRuntimeMonth() const noexcept { return m_uefiRuntimeMonth; }
    [[nodiscard]] uint8_t  getUefiRuntimeDay() const noexcept { return m_uefiRuntimeDay; }
};

} // namespace micant::km::sec_baremetal
