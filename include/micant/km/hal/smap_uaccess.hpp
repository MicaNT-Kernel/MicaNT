#pragma once
// ============================================================================
// MicaNT: Hardware CR4.SMAP (Supervisor Mode Access Prevention) & Guarded
//         STAC/CLAC Ring-0 <-> Ring-3 User-Copy Primitives (smap_uaccess.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 hardware SMAP controller:
//     - Probes CPUID Leaf 7.0 EBX[20] (SMAP) and arms CR4.SMAP (bit 21)
//     - Enforces RFLAGS.AC = 0 across all kernel, driver, interrupt & scheduler
//       execution so accidental Ring-0 reads/writes of U/S=1 pages fault in HW
//     - Provides nest-safe RAII SmapUserAccessGuard (STAC / CLAC) and validated
//       copyFromUser / copyToUser / copyUserAsciiString helpers.
//
// Clean-Room ISO C++23. Zero host STL dependencies.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::smap {

inline volatile uint32_t g_smapHardwareActive{0};
inline volatile uint32_t g_smapCopyCount{0};

inline bool isSmapActive() noexcept {
    return __atomic_load_n(&g_smapHardwareActive, __ATOMIC_RELAXED) != 0u;
}

inline uint32_t getSmapCopyCount() noexcept {
    return __atomic_load_n(&g_smapCopyCount, __ATOMIC_RELAXED);
}

inline void clacIfSmap() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    if (isSmapActive()) {
        __asm__ __volatile__(".byte 0x0F, 0x01, 0xCA" ::: "memory", "cc"); // clac (0F 01 CA)
    }
#endif
}

inline void stacIfSmap() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    if (isSmapActive()) {
        __asm__ __volatile__(".byte 0x0F, 0x01, 0xCB" ::: "memory", "cc"); // stac (0F 01 CB)
    }
#endif
}

/**
 * @brief Probe CPUID Leaf 7.0 EBX[20] (SMAP) and arm CR4.SMAP (bit 21) on this core.
 */
inline bool enableSmapIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return false;
    uint32_t eax = 7, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    if ((ebx & (1u << 20)) == 0) return false;

    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 21); // CR4.SMAP
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    if ((cr4 & (1ULL << 21)) != 0) {
        __atomic_store_n(&g_smapHardwareActive, 1u, __ATOMIC_RELEASE);
        __asm__ __volatile__(".byte 0x0F, 0x01, 0xCA" ::: "memory", "cc"); // clac: lock SMAP immediately!
        return true;
    }
#endif
    return false;
}

/**
 * @brief Nest-safe RAII hardware STAC/CLAC guard for audited Ring-0 <-> Ring-3 transfers.
 */
class SmapUserAccessGuard {
private:
    bool m_armed{false};

public:
    SmapUserAccessGuard() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (isSmapActive()) {
            uint64_t rflags = 0;
            __asm__ __volatile__("pushfq; popq %0" : "=r"(rflags));
            if ((rflags & (1ULL << 18)) == 0) {
                __asm__ __volatile__(".byte 0x0F, 0x01, 0xCB" ::: "memory", "cc"); // stac (0F 01 CB)
                m_armed = true;
            }
        }
#endif
    }

    ~SmapUserAccessGuard() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (m_armed) {
            __asm__ __volatile__(".byte 0x0F, 0x01, 0xCA" ::: "memory", "cc"); // clac (0F 01 CA)
        }
#endif
    }

    SmapUserAccessGuard(const SmapUserAccessGuard&) = delete;
    SmapUserAccessGuard& operator=(const SmapUserAccessGuard&) = delete;
};

inline bool copyFromUser(void* kernelDst, uint64_t userSrcVa, size_t len) noexcept {
    if (!kernelDst || userSrcVa == 0 || len == 0) return false;
    if (!mm_baremetal::BareMetalVadTable::get().probeUserRange(userSrcVa, len, false)) return false;
    {
        SmapUserAccessGuard uac;
        std::memcpy(kernelDst, reinterpret_cast<const void*>(userSrcVa), len);
    }
    __atomic_fetch_add(&g_smapCopyCount, 1u, __ATOMIC_RELAXED);
    return true;
}

inline bool copyToUser(uint64_t userDstVa, const void* kernelSrc, size_t len) noexcept {
    if (!kernelSrc || userDstVa == 0 || len == 0) return false;
    if (!mm_baremetal::BareMetalVadTable::get().probeUserRange(userDstVa, len, true)) return false;
    {
        SmapUserAccessGuard uac;
        std::memcpy(reinterpret_cast<void*>(userDstVa), kernelSrc, len);
    }
    __atomic_fetch_add(&g_smapCopyCount, 1u, __ATOMIC_RELAXED);
    return true;
}

inline bool copyUserAsciiString(char* kernelDst, size_t dstCap, uint64_t userSrcVa) noexcept {
    if (!kernelDst || dstCap < 2 || userSrcVa == 0) return false;
    const auto* vad = mm_baremetal::BareMetalVadTable::get().findVad(userSrcVa);
    if (!vad) return false;
    size_t maxAvail = static_cast<size_t>(vad->endVa - userSrcVa);
    size_t limit = (dstCap - 1 < maxAvail) ? (dstCap - 1) : maxAvail;
    size_t i = 0;
    {
        SmapUserAccessGuard uac;
        const auto* src = reinterpret_cast<const char*>(userSrcVa);
        while (i < limit && src[i] != '\0') {
            kernelDst[i] = src[i];
            ++i;
        }
    }
    kernelDst[i] = '\0';
    __atomic_fetch_add(&g_smapCopyCount, 1u, __ATOMIC_RELAXED);
    return i > 0;
}

} // namespace micant::km::smap
