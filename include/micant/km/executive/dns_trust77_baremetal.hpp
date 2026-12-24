#pragma once
/**
 * @file dns_trust77_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 DNS Client Resolver/Cache & Authenticode
 *        WinVerifyTrust / CryptCAT Catalog Executive (Milestone 77).
 *
 * Bridges:
 *   - SMP-safe Ring-0 DNS Resolver Cache (A, AAAA, CNAME, PTR, MX, TXT, SRV)
 *     with trailing-dot normalization, dynamic cache insertion, & flush
 *   - Live Ring-0 SHA-256 + RFC 8032 Ed25519 Code Integrity (BareMetalCngCiEngine)
 *     for authentic WinVerifyTrust & CryptCATAdminEnumCatalogFromHash verification
 *   - Per-PID HCATADMIN handle table (disjoint tag 0x68000000ULL, 4-point auto-reclaim)
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL, zero proprietary headers.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/dns_trust77.hpp"
#include "micant/km/executive/cng_ci_baremetal.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::dns_trust77_baremetal {

class BareMetalDnsTrust77Engine {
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

    static constexpr size_t MAX_DNS_RECORDS = 64u;
    static constexpr size_t MAX_CAT_HANDLES = 64u;

    static BareMetalDnsTrust77Engine& get() noexcept {
        static BareMetalDnsTrust77Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard lk(m_lock);
        if (m_initialized) return;
        std::memset(m_records, 0, sizeof(m_records));
        std::memset(m_catHandles, 0, sizeof(m_catHandles));
        std::memset(m_ntoskrnlSha256, 0, sizeof(m_ntoskrnlSha256));
        m_ntoskrnlHashCached = false;

        // Pre-seed canonical Windows NT local hosts + sovereign zone records (flags=1 = built-in)
        addRecordA("localhost",       0x0100007Fu /*127.0.0.1*/, 86400u, 1u);
        {
            uint8_t lo6[16]{}; lo6[15] = 1u;
            addRecordAAAA("localhost", lo6, 86400u, 1u);
        }
        addRecordA("micant.local",    0x0F02000Au /*10.0.2.15*/, 3600u, 1u);
        addRecordA("micant-workstat", 0x0F02000Au /*10.0.2.15*/, 3600u, 1u);
        {
            uint8_t ll6[16] = {0xFE,0x80,0,0, 0,0,0,0, 0x50,0x54,0x00,0xFF, 0xFE,0x12,0x34,0x56};
            addRecordAAAA("micant.local", ll6, 3600u, 1u);
        }
        addRecordStr("www.micant.local",       micant::abi::MICA_DNS_TYPE_CNAME, "micant.local", 3600u, 1u, 0u, 0u, 0u);
        addRecordStr("1.0.0.127.in-addr.arpa", micant::abi::MICA_DNS_TYPE_PTR,   "localhost",    86400u, 1u, 0u, 0u, 0u);
        addRecordStr("micant.local",           micant::abi::MICA_DNS_TYPE_MX,    "mail.micant.local", 3600u, 1u, 10u, 0u, 0u);
        addRecordStr("micant.local",           micant::abi::MICA_DNS_TYPE_TEXT,  "v=spf1 ip4:10.0.2.0/24 ~all", 3600u, 1u, 0u, 0u, 0u);
        addRecordStr("_ldap._tcp.micant.local",micant::abi::MICA_DNS_TYPE_SRV,   "micant.local", 3600u, 1u, 0u, 100u, 389u);
        addRecordA("dns.google",      0x08080808u /*8.8.8.8*/,   300u,  1u);

        m_initialized = true;
    }

    void noteApCall() noexcept {
        __atomic_add_fetch(&m_apCalls, 1u, __ATOMIC_RELAXED);
    }

    // ------------------------------------------------------------------------
    // 1. Ring-0 DNS Client Resolver & Cache Operations
    // ------------------------------------------------------------------------

    uint32_t dnsQuery(
        const char* rawName, uint16_t wType,
        micant::abi::MicaDnsRecordEntry* dst, uint32_t maxCount,
        uint32_t& outCount, uint32_t& outTotal
    ) noexcept {
        if (!m_initialized) initialize();
        outCount = 0u;
        outTotal = 0u;
        if (!rawName || rawName[0] == '\0') return 123u; // ERROR_INVALID_NAME

        char norm[64]{};
        normalizeHost(rawName, norm, sizeof(norm));
        if (norm[0] == '\0') return 123u;

        IrqTicketGuard lk(m_lock);
        ++m_dnsQueriesTotal;
        bool sawNameAnyType = false;
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (!m_records[i].inUse) continue;
            if (!strEqCI(m_records[i].rec.name, norm)) continue;
            sawNameAnyType = true;
            if (wType != 0x00FFu && wType != 0u && m_records[i].rec.recordType != wType) continue;
            ++outTotal;
            if (dst && outCount < maxCount) {
                dst[outCount++] = m_records[i].rec;
            }
        }
        if (outTotal > 0u) {
            ++m_dnsCacheHits;
            return 0u;
        }
        return sawNameAnyType ? micant::abi::MICA_DNS_INFO_NO_RECORDS
                              : micant::abi::MICA_DNS_ERROR_RCODE_NAME_ERROR;
    }

    uint32_t dnsCacheList(
        micant::abi::MicaDnsRecordEntry* dst, uint32_t maxCount,
        uint32_t& outCount, uint32_t& outTotal
    ) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        outCount = 0u;
        outTotal = 0u;
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (!m_records[i].inUse) continue;
            ++outTotal;
            if (dst && outCount < maxCount) dst[outCount++] = m_records[i].rec;
        }
        return 0u;
    }

    uint32_t dnsCacheAdd(const char* rawName, uint16_t wType, uint32_t ipv4, uint32_t ttl, const char* target) noexcept {
        if (!m_initialized) initialize();
        if (!rawName || rawName[0] == '\0') return 87u;
        char norm[64]{};
        normalizeHost(rawName, norm, sizeof(norm));
        if (norm[0] == '\0') return 123u;

        IrqTicketGuard lk(m_lock);
        // Update existing matching dynamic entry if present
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (m_records[i].inUse && m_records[i].rec.recordType == wType && strEqCI(m_records[i].rec.name, norm)) {
                m_records[i].rec.ipv4 = ipv4;
                m_records[i].rec.ttl  = ttl ? ttl : 300u;
                if (target && target[0]) copyStr(m_records[i].rec.target, target, sizeof(m_records[i].rec.target));
                return 0u;
            }
        }
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (!m_records[i].inUse) {
                m_records[i].inUse = true;
                auto& r = m_records[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.recordType = wType ? wType : micant::abi::MICA_DNS_TYPE_A;
                r.ttl        = ttl ? ttl : 300u;
                r.flags      = 2u; // dynamic cache entry
                r.ipv4       = ipv4;
                copyStr(r.name, norm, sizeof(r.name));
                if (target && target[0]) copyStr(r.target, target, sizeof(r.target));
                return 0u;
            }
        }
        return 8u; // ERROR_NOT_ENOUGH_MEMORY
    }

    uint32_t dnsCacheFlush(const char* singleName) noexcept {
        if (!m_initialized) initialize();
        char norm[64]{};
        if (singleName && singleName[0]) normalizeHost(singleName, norm, sizeof(norm));
        IrqTicketGuard lk(m_lock);
        ++m_dnsCacheFlushes;
        uint32_t removed = 0u;
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (!m_records[i].inUse) continue;
            if ((m_records[i].rec.flags & 1u) != 0u) continue; // preserve built-in hosts/static zone entries
            if (norm[0] == '\0' || strEqCI(m_records[i].rec.name, norm)) {
                m_records[i].inUse = false;
                ++removed;
            }
        }
        return removed;
    }

    // ------------------------------------------------------------------------
    // 2. Per-PID HCATADMIN Handle Table (Disjoint Tag 0x68000000ULL)
    // ------------------------------------------------------------------------

    uint64_t acquireCatAdmin(uint32_t ownerPid) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_CAT_HANDLES; ++i) {
            if (!m_catHandles[i].inUse) {
                m_catHandles[i].inUse    = true;
                m_catHandles[i].ownerPid = ownerPid;
                ++m_catHandlesOpened;
                ++m_catHandlesActive;
                return micant::abi::MICA_CATADMIN_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
            }
        }
        return 0ULL;
    }

    bool releaseCatAdmin(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_CATADMIN_HANDLE_TAG) return false;
        uint32_t idx = static_cast<uint32_t>(handle & 0x00FFFFFFULL);
        if (idx == 0u || idx > MAX_CAT_HANDLES) return false;
        IrqTicketGuard lk(m_lock);
        auto& h = m_catHandles[idx - 1u];
        if (!h.inUse || (ownerPid != 0u && h.ownerPid != ownerPid)) return false;
        h.inUse    = false;
        h.ownerPid = 0u;
        if (m_catHandlesActive > 0u) --m_catHandlesActive;
        return true;
    }

    bool isValidCatAdmin(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_CATADMIN_HANDLE_TAG) return false;
        uint32_t idx = static_cast<uint32_t>(handle & 0x00FFFFFFULL);
        if (idx == 0u || idx > MAX_CAT_HANDLES) return false;
        IrqTicketGuard lk(m_lock);
        const auto& h = m_catHandles[idx - 1u];
        return h.inUse && (ownerPid == 0u || h.ownerPid == ownerPid);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_CAT_HANDLES; ++i) {
            if (m_catHandles[i].inUse && m_catHandles[i].ownerPid == pid) {
                m_catHandles[i].inUse    = false;
                m_catHandles[i].ownerPid = 0u;
                if (m_catHandlesActive > 0u) --m_catHandlesActive;
                ++m_catHandlesAutoReclaimed;
            }
        }
    }

    // ------------------------------------------------------------------------
    // 3. Live Ring-0 Authenticode (SHA-256 + RFC 8032 Ed25519) & System Catalog
    // ------------------------------------------------------------------------

    uint32_t verifyFileTrust(const char* rawPath, uint8_t outHash32[32]) noexcept {
        if (!m_initialized) initialize();
        if (!rawPath || rawPath[0] == '\0') return 0x80070057u; // E_INVALIDARG
        char ntfsPath[96]{};
        stripDrivePrefix(rawPath, ntfsPath, sizeof(ntfsPath));

        micant::abi::MicaCiValidateResult ciRes{};
        int32_t st = micant::km::cng_ci::BareMetalCngCiEngine::get().ciValidateFile(ntfsPath, nullptr, ciRes);
        if (outHash32) std::memcpy(outHash32, ciRes.imageSha256, 32u);

        IrqTicketGuard lk(m_lock);
        ++m_trustVerifiesTotal;
        if (st == 0 && ciRes.hasValidManifest != 0u && ciRes.hasValidEd25519Sig != 0u &&
            ciRes.trustedRootMatched != 0u && ciRes.tamperDetected == 0u) {
            std::memcpy(m_ntoskrnlSha256, ciRes.imageSha256, 32u);
            m_ntoskrnlHashCached = true;
            ++m_trustVerifiesSucceeded;
            return 0u; // ERROR_SUCCESS (Trusted Ed25519 Authenticode!)
        }
        ++m_trustVerifiesRejected;
        if (st == static_cast<int32_t>(0xC0000034u)) return 0x80070002u; // FILE_NOT_FOUND
        return micant::abi::MICA_TRUST_E_NOSIGNATURE;
    }

    uint32_t enumCatalogByHash(
        uint32_t ownerPid, uint64_t hCatAdmin,
        const uint8_t* hash, uint32_t hashLen,
        char* outCatPath, size_t outCatCap
    ) noexcept {
        if (!m_initialized) initialize();
        if (!isValidCatAdmin(ownerPid, hCatAdmin)) return 6u; // ERROR_INVALID_HANDLE
        if (!hash || hashLen != 32u || !outCatPath || outCatCap == 0u) return 87u;

        bool haveCached = false;
        {
            IrqTicketGuard lk(m_lock);
            haveCached = m_ntoskrnlHashCached;
        }
        if (!haveCached) {
            // Hydrate live ntoskrnl.exe SHA-256 outside spinlock from NTFS + Ed25519 CI
            micant::abi::MicaCiValidateResult ciRes{};
            int32_t st = micant::km::cng_ci::BareMetalCngCiEngine::get().ciValidateFile(
                "\\Windows\\System32\\ntoskrnl.exe", nullptr, ciRes
            );
            if (st == 0 && ciRes.hasValidManifest != 0u && ciRes.hasValidEd25519Sig != 0u &&
                ciRes.tamperDetected == 0u) {
                IrqTicketGuard lk(m_lock);
                std::memcpy(m_ntoskrnlSha256, ciRes.imageSha256, 32u);
                m_ntoskrnlHashCached = true;
            }
        }

        IrqTicketGuard lk(m_lock);
        ++m_catalogLookupsTotal;
        if (m_ntoskrnlHashCached && std::memcmp(hash, m_ntoskrnlSha256, 32u) == 0) {
            copyStr(outCatPath,
                    "C:\\Windows\\System32\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\micant_core.cat",
                    outCatCap);
            return 0u;
        }
        return 1168u; // ERROR_NOT_FOUND
    }

    void fillTelemetry(micant::abi::MicaDnsTrust77Telemetry& tel, uint32_t wdkCalls) noexcept {
        if (!m_initialized) initialize();
        std::memset(&tel, 0, sizeof(tel));
        IrqTicketGuard lk(m_lock);
        uint32_t activeDns = 0u;
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (m_records[i].inUse) ++activeDns;
        }
        tel.magic                   = micant::abi::MICA_DNS_TRUST77_MAGIC;
        tel.dnsQueriesTotal         = m_dnsQueriesTotal;
        tel.dnsCacheHits            = m_dnsCacheHits;
        tel.dnsCacheEntriesActive   = activeDns;
        tel.dnsCacheFlushes         = m_dnsCacheFlushes;
        tel.catHandlesOpened        = m_catHandlesOpened;
        tel.catHandlesActive        = m_catHandlesActive;
        tel.catHandlesAutoReclaimed = m_catHandlesAutoReclaimed;
        tel.trustVerifiesTotal      = m_trustVerifiesTotal;
        tel.trustVerifiesSucceeded  = m_trustVerifiesSucceeded;
        tel.trustVerifiesRejected   = m_trustVerifiesRejected;
        tel.catalogLookupsTotal     = m_catalogLookupsTotal;
        tel.apDnsTrustCalls         = __atomic_load_n(&m_apCalls, __ATOMIC_ACQUIRE);
        tel.wdkDnsTrustCalls        = wdkCalls;
        tel.wdkExportCount          = 248u;
        tel.knownDllCount           = 34u;
    }

private:
    struct DnsSlot {
        bool                            inUse;
        micant::abi::MicaDnsRecordEntry rec;
    };
    struct CatHandleSlot {
        bool     inUse;
        uint32_t ownerPid;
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

    static void copyStr(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static void normalizeHost(const char* src, char* dst, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t n = 0u;
        if (src) {
            while (src[n] && n + 1u < cap) { dst[n] = toLower(src[n]); ++n; }
        }
        while (n > 0u && dst[n - 1u] == '.') --n;
        dst[n] = '\0';
    }

    static void stripDrivePrefix(const char* src, char* dst, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        if (src && src[0] && src[1] == ':') src += 2;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) {
                dst[i] = (src[i] == '/') ? '\\' : src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    void addRecordA(const char* name, uint32_t ipv4, uint32_t ttl, uint32_t flags) noexcept {
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (!m_records[i].inUse) {
                m_records[i].inUse = true;
                auto& r = m_records[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.recordType = micant::abi::MICA_DNS_TYPE_A;
                r.ttl        = ttl;
                r.flags      = flags;
                r.ipv4       = ipv4;
                copyStr(r.name, name, sizeof(r.name));
                return;
            }
        }
    }

    void addRecordAAAA(const char* name, const uint8_t ip6[16], uint32_t ttl, uint32_t flags) noexcept {
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (!m_records[i].inUse) {
                m_records[i].inUse = true;
                auto& r = m_records[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.recordType = micant::abi::MICA_DNS_TYPE_AAAA;
                r.ttl        = ttl;
                r.flags      = flags;
                std::memcpy(r.ipv6, ip6, 16u);
                copyStr(r.name, name, sizeof(r.name));
                return;
            }
        }
    }

    void addRecordStr(const char* name, uint16_t type, const char* target, uint32_t ttl, uint32_t flags,
                      uint16_t prio, uint16_t weight, uint16_t port) noexcept {
        for (size_t i = 0; i < MAX_DNS_RECORDS; ++i) {
            if (!m_records[i].inUse) {
                m_records[i].inUse = true;
                auto& r = m_records[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.recordType = type;
                r.priority   = prio;
                r.weight     = weight;
                r.port       = port;
                r.ttl        = ttl;
                r.flags      = flags;
                copyStr(r.name,   name,   sizeof(r.name));
                copyStr(r.target, target, sizeof(r.target));
                return;
            }
        }
    }

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool          m_initialized{false};
    DnsSlot       m_records[MAX_DNS_RECORDS]{};
    CatHandleSlot m_catHandles[MAX_CAT_HANDLES]{};
    bool          m_ntoskrnlHashCached{false};
    uint8_t       m_ntoskrnlSha256[32]{};
    uint32_t      m_dnsQueriesTotal{0u};
    uint32_t      m_dnsCacheHits{0u};
    uint32_t      m_dnsCacheFlushes{0u};
    uint32_t      m_catHandlesOpened{0u};
    uint32_t      m_catHandlesActive{0u};
    uint32_t      m_catHandlesAutoReclaimed{0u};
    uint32_t      m_trustVerifiesTotal{0u};
    uint32_t      m_trustVerifiesSucceeded{0u};
    uint32_t      m_trustVerifiesRejected{0u};
    uint32_t      m_catalogLookupsTotal{0u};
    volatile uint32_t m_apCalls{0u};
};

} // namespace micant::km::dns_trust77_baremetal
