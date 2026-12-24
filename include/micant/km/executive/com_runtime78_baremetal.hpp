#pragma once
/**
 * @file com_runtime78_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 COM/WinRT Class Catalog, RFC 4122 v4
 *        GUID Generator & MTA Usage Executive (Milestone 78).
 *
 * Provides:
 *   - SMP-safe Ring-0 COM & WinRT ActivatableClassId registration table with
 *     per-PID disjoint handle tag MICA_COM_REG_HANDLE_TAG (0x6A000000ULL)
 *   - 4-point exit/crash automatic handle reclamation (zero leaks!)
 *   - Pre-seeded canonical Windows Runtime system classes
 *     ("Windows.Foundation.Uri", "Windows.System.Profile.AnalyticsInfo")
 *   - Hardware RDRAND + TSC RFC 4122 Version 4 GUID generation
 *   - Global MTA usage reference counting (CoIncrementMTAUsage/CoDecrementMTAUsage)
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/com_runtime78.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::com_runtime78_baremetal {

class BareMetalComRuntime78Engine {
public:
    struct IrqTicketGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t rflags{0};
        explicit IrqTicketGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqTicketGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__)
            if ((rflags & 0x200ULL) != 0ULL) {
                __asm__ __volatile__("sti" ::: "memory");
            }
#endif
        }
    };

    static constexpr size_t MAX_COM_CLASSES = 64u;

    static BareMetalComRuntime78Engine& get() noexcept {
        static BareMetalComRuntime78Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard lk(m_lock);
        if (m_initialized) return;
        std::memset(m_classes, 0, sizeof(m_classes));
        m_nextCookie = 0x7800u;

        // Pre-seed 2 built-in Windows Runtime system classes (ownerPid=4, flags=1 = built-in)
        static constexpr micant::abi::MicaComGuid16 kGuidWinUri =
            {0x44A9796Fu, 0x723Eu, 0x4FDFu, {0xA2,0x18,0x03,0x3E,0x75,0xB0,0xC0,0x84}};
        static constexpr micant::abi::MicaComGuid16 kGuidAnalytics =
            {0x1D5EE066u, 0x188Du, 0x5BA9u, {0x43,0x87,0xAC,0xAE,0xB0,0xE7,0xE3,0x05}};
        seedBuiltin(kGuidWinUri,    "Windows.Foundation.Uri");
        seedBuiltin(kGuidAnalytics, "Windows.System.Profile.AnalyticsInfo");

        m_initialized = true;
    }

    void noteApCall() noexcept {
        __atomic_add_fetch(&m_apCalls, 1u, __ATOMIC_RELAXED);
    }

    uint64_t registerClass(
        uint32_t ownerPid,
        const micant::abi::MicaComGuid16& clsid,
        uint32_t clsContext,
        uint32_t flags,
        const char* activatableClassId,
        uint32_t& outCookie
    ) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_COM_CLASSES; ++i) {
            if (!m_classes[i].inUse) {
                m_classes[i].inUse = true;
                auto& e = m_classes[i].entry;
                std::memset(&e, 0, sizeof(e));
                uint64_t h = micant::abi::MICA_COM_REG_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
                e.regHandle  = h;
                e.ownerPid   = ownerPid;
                e.clsContext = clsContext ? clsContext : 1u;
                e.flags      = flags;
                e.cookie     = ++m_nextCookie;
                e.clsid      = clsid;
                if (activatableClassId && activatableClassId[0]) {
                    copyStr(e.activatableClassId, activatableClassId, sizeof(e.activatableClassId));
                }
                outCookie = e.cookie;
                ++m_comRegsOpened;
                ++m_comRegsActive;
                return h;
            }
        }
        outCookie = 0u;
        return 0ULL;
    }

    bool revokeClass(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_COM_REG_HANDLE_TAG) return false;
        uint32_t idx = static_cast<uint32_t>(handle & 0x00FFFFFFULL);
        if (idx == 0u || idx > MAX_COM_CLASSES) return false;
        IrqTicketGuard lk(m_lock);
        auto& sl = m_classes[idx - 1u];
        if (!sl.inUse || (sl.entry.flags & 1u) != 0u) return false; // protect built-ins
        if (ownerPid != 0u && sl.entry.ownerPid != ownerPid) return false;
        sl.inUse = false;
        std::memset(&sl.entry, 0, sizeof(sl.entry));
        if (m_comRegsActive > 0u) --m_comRegsActive;
        return true;
    }

    bool queryClass(
        const micant::abi::MicaComGuid16* clsid,
        const char* activatableClassId,
        micant::abi::MicaComClassEntry& outEntry
    ) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_comLookupsTotal;
        bool byName = (activatableClassId && activatableClassId[0] != '\0');
        for (size_t i = 0; i < MAX_COM_CLASSES; ++i) {
            if (!m_classes[i].inUse) continue;
            if (byName) {
                if (strEqCI(m_classes[i].entry.activatableClassId, activatableClassId)) {
                    outEntry = m_classes[i].entry;
                    return true;
                }
            } else if (clsid && guidEq(m_classes[i].entry.clsid, *clsid)) {
                outEntry = m_classes[i].entry;
                return true;
            }
        }
        return false;
    }

    void listClasses(
        micant::abi::MicaComClassEntry* dst, uint32_t maxCount,
        uint32_t& outCount, uint32_t& outTotal
    ) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        outCount = 0u;
        outTotal = 0u;
        for (size_t i = 0; i < MAX_COM_CLASSES; ++i) {
            if (!m_classes[i].inUse) continue;
            ++outTotal;
            if (dst && outCount < maxCount) dst[outCount++] = m_classes[i].entry;
        }
    }

    void generateGuid(micant::abi::MicaComGuid16& outGuid) noexcept {
        if (!m_initialized) initialize();
        uint64_t r0 = entropy64();
        uint64_t r1 = entropy64();
        IrqTicketGuard lk(m_lock);
        uint64_t seq = ++m_guidSeq;
        r0 ^= (seq * 0x9E3779B97F4A7C15ULL);
        r1 ^= ((seq + 1ULL) * 0xBF58476D1CE4E5B9ULL);
        ++m_guidsGenerated;

        outGuid.data1 = static_cast<uint32_t>(r0 & 0xFFFFFFFFu);
        outGuid.data2 = static_cast<uint16_t>((r0 >> 32) & 0xFFFFu);
        outGuid.data3 = static_cast<uint16_t>(((r0 >> 48) & 0x0FFFu) | 0x4000u); // RFC 4122 Version 4
        for (int i = 0; i < 8; ++i) {
            outGuid.data4[i] = static_cast<uint8_t>((r1 >> (i * 8)) & 0xFFu);
        }
        outGuid.data4[0] = static_cast<uint8_t>((outGuid.data4[0] & 0x3Fu) | 0x80u); // RFC 4122 Variant 1
    }

    uint32_t incMtaUsage() noexcept {
        IrqTicketGuard lk(m_lock);
        return ++m_mtaUsageRefCount;
    }

    uint32_t decMtaUsage() noexcept {
        IrqTicketGuard lk(m_lock);
        if (m_mtaUsageRefCount > 0u) --m_mtaUsageRefCount;
        return m_mtaUsageRefCount;
    }

    void noteWinRtOp(uint32_t kind, uint32_t count) noexcept {
        IrqTicketGuard lk(m_lock);
        if (kind == 1u) m_winrtActivationsTotal += (count ? count : 1u);
        else            m_hstringsTrackedTotal  += (count ? count : 1u);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_COM_CLASSES; ++i) {
            if (m_classes[i].inUse && (m_classes[i].entry.flags & 1u) == 0u &&
                m_classes[i].entry.ownerPid == pid) {
                m_classes[i].inUse = false;
                std::memset(&m_classes[i].entry, 0, sizeof(m_classes[i].entry));
                if (m_comRegsActive > 0u) --m_comRegsActive;
                ++m_comRegsAutoReclaimed;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaComRt78Telemetry& tel, uint32_t wdkCalls, uint32_t apiSetCount) noexcept {
        if (!m_initialized) initialize();
        std::memset(&tel, 0, sizeof(tel));
        IrqTicketGuard lk(m_lock);
        tel.magic                 = micant::abi::MICA_COM_RT78_MAGIC;
        tel.comRegsOpened         = m_comRegsOpened;
        tel.comRegsActive         = m_comRegsActive;
        tel.comRegsAutoReclaimed  = m_comRegsAutoReclaimed;
        tel.comLookupsTotal       = m_comLookupsTotal;
        tel.winrtActivationsTotal = m_winrtActivationsTotal;
        tel.hstringsTrackedTotal  = m_hstringsTrackedTotal;
        tel.mtaUsageRefCount      = m_mtaUsageRefCount;
        tel.guidsGenerated        = m_guidsGenerated;
        tel.apComRtCalls          = __atomic_load_n(&m_apCalls, __ATOMIC_ACQUIRE);
        tel.wdkComRtCalls         = wdkCalls;
        tel.wdkExportCount        = 256u;
        tel.knownDllCount         = 36u;
        tel.apiSetContractCount   = apiSetCount;
    }

private:
    struct ClassSlot {
        bool                          inUse;
        micant::abi::MicaComClassEntry entry;
    };

    static char toLower(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    }

    static bool strEqCI(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        size_t i = 0u;
        while (a[i] && b[i]) {
            if (toLower(a[i]) != toLower(b[i])) return false;
            ++i;
        }
        return a[i] == '\0' && b[i] == '\0';
    }

    static bool guidEq(const micant::abi::MicaComGuid16& a, const micant::abi::MicaComGuid16& b) noexcept {
        return std::memcmp(&a, &b, sizeof(a)) == 0;
    }

    static void copyStr(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static uint64_t entropy64() noexcept {
        uint64_t v = 0ULL;
#if defined(__x86_64__)
        uint32_t lo = 0u, hi = 0u;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        v = (static_cast<uint64_t>(hi) << 32) | lo;
        uint64_t rd = 0ULL;
        uint8_t ok = 0u;
        __asm__ __volatile__("rdrand %0; setc %1" : "=r"(rd), "=qm"(ok));
        if (ok) v ^= rd;
#endif
        v ^= v >> 30; v *= 0xBF58476D1CE4E5B9ULL;
        v ^= v >> 27; v *= 0x94D049BB133111EBULL;
        v ^= v >> 31;
        return v;
    }

    void seedBuiltin(const micant::abi::MicaComGuid16& g, const char* clsId) noexcept {
        for (size_t i = 0; i < MAX_COM_CLASSES; ++i) {
            if (!m_classes[i].inUse) {
                m_classes[i].inUse = true;
                auto& e = m_classes[i].entry;
                std::memset(&e, 0, sizeof(e));
                e.regHandle  = micant::abi::MICA_COM_REG_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
                e.ownerPid   = 4u;
                e.clsContext = 1u;
                e.flags      = 1u; // built-in system WinRT class
                e.cookie     = static_cast<uint32_t>(i + 1u);
                e.clsid      = g;
                copyStr(e.activatableClassId, clsId, sizeof(e.activatableClassId));
                return;
            }
        }
    }

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool      m_initialized{false};
    ClassSlot m_classes[MAX_COM_CLASSES]{};
    uint32_t  m_nextCookie{0x7800u};
    uint64_t  m_guidSeq{0x78000001ULL};
    uint32_t  m_comRegsOpened{0u};
    uint32_t  m_comRegsActive{0u};
    uint32_t  m_comRegsAutoReclaimed{0u};
    uint32_t  m_comLookupsTotal{0u};
    uint32_t  m_winrtActivationsTotal{0u};
    uint32_t  m_hstringsTrackedTotal{0u};
    uint32_t  m_mtaUsageRefCount{0u};
    uint32_t  m_guidsGenerated{0u};
    volatile uint32_t m_apCalls{0u};
};

} // namespace micant::km::com_runtime78_baremetal
