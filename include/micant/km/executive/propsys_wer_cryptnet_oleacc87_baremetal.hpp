#pragma once
/**
 * @file propsys_wer_cryptnet_oleacc87_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 Executive for:
 *        - Windows Property System Engine (propsys.dll 59th, Handle Tag 0x92)
 *        - Windows Error Reporting Engine (wer.dll 60th, Handle Tag 0x94)
 *        - CryptoAPI Network Retrieval & Cache Engine (cryptnet.dll 61st)
 *        - Active Accessibility / MSAA Engine (oleacc.dll 62nd, Handle Tag 0x96)
 *        (Milestone 87).
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL. Zero Ring-0 FPU/XMM.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::propsys_wer_cryptnet_oleacc87_baremetal {

class BareMetalM87Engine {
public:
    struct IrqTicketGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t savedFlags{0};
        explicit IrqTicketGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(savedFlags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqTicketGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if ((savedFlags & 0x200ULL) != 0ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };

    static constexpr size_t MAX_PROP_STORES    = 12u;
    static constexpr size_t MAX_PROPS_PER_STR  = 12u;
    static constexpr size_t MAX_WER_REPORTS    = 12u;
    static constexpr size_t MAX_WER_MEMBLKS    = 16u;
    static constexpr size_t MAX_CNET_CACHE     = 16u;
    static constexpr size_t MAX_OLEACC_OBJS    = 16u;

    struct PropEntry {
        bool     inUse;
        uint8_t  guid[16];
        uint32_t pid;
        uint32_t vt;
        uint32_t u32Val;
        char     strVal[64];
    };

    struct PropStoreSlot {
        bool      inUse;
        uint64_t  handle;
        uint32_t  ownerPid;
        uint32_t  count;
        uint32_t  commitCount;
        PropEntry entries[MAX_PROPS_PER_STR];
    };

    struct WerReportSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t repType;
        uint32_t dumpCount;
        uint32_t paramMask;
        bool     submitted;
        uint32_t submitResult;
        char     eventType[64];
        char     paramNames[10][24];
        char     paramValues[10][48];
    };

    struct WerMemBlkSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint64_t addr;
        uint32_t size;
    };

    struct CNetCacheSlot {
        bool     inUse;
        uint32_t oidKind;
        uint32_t derLen;
        char     url[96];
        uint8_t  derBytes[96];
    };

    struct OleAccSlot {
        bool     inUse;
        uint64_t handle;
        uint64_t hwnd;
        uint32_t ownerPid;
        uint32_t idObject;
        uint32_t role;
        uint32_t state;
        uint32_t childCount;
        char     name[64];
        char     value[64];
    };

    static BareMetalM87Engine& get() noexcept {
        static BareMetalM87Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        if (m_initialized) return;
        std::memset(m_propStores, 0, sizeof(m_propStores));
        std::memset(m_werReports, 0, sizeof(m_werReports));
        std::memset(m_werMemBlks, 0, sizeof(m_werMemBlks));
        std::memset(m_cnetCache,  0, sizeof(m_cnetCache));
        std::memset(m_oleAccs,    0, sizeof(m_oleAccs));

        m_nextPropId = 1u;
        m_nextWerId  = 1u;
        m_nextAccId  = 1u;

        m_propOpened       = 0u;
        m_propActive       = 0u;
        m_propReclaimed    = 0u;
        m_propSetsTotal    = 0u;
        m_propCommitsTotal = 0u;
        m_werOpened        = 0u;
        m_werActive        = 0u;
        m_werReclaimed     = 0u;
        m_werSubmitted     = 0u;
        m_werMemActive     = 0u;
        m_cnetRetrievals   = 0u;
        m_cnetCacheHits    = 0u;
        m_cnetFlushes      = 0u;
        m_accOpened        = 0u;
        m_accActive        = 0u;
        m_accReclaimed     = 0u;
        m_accPropUpdates   = 0u;
        m_apOpsTotal       = 0u;
        m_initialized      = true;
    }

    void noteApOp() noexcept { __atomic_add_fetch(&m_apOpsTotal, 1u, __ATOMIC_RELAXED); }

    // ========================================================================
    // 1. Property System Executive (propsys.dll 59th, Handle Tag 0x92000000)
    // ========================================================================

    uint32_t propCreateStore(uint32_t pid, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_PROP_STORES; ++i) {
            if (!m_propStores[i].inUse) {
                auto& s = m_propStores[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse    = true;
                s.handle   = micant::abi::MICA_PROPSYS_HANDLE_TAG | static_cast<uint64_t>(m_nextPropId++);
                s.ownerPid = pid;
                m_propOpened++;
                m_propActive++;
                outHandle = s.handle;
                return 0u;
            }
        }
        return 8u;
    }

    bool propCloseStore(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_PROPSYS_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_PROP_STORES; ++i) {
            if (m_propStores[i].inUse && m_propStores[i].handle == handle && (pid == 4u || m_propStores[i].ownerPid == pid)) {
                std::memset(&m_propStores[i], 0, sizeof(PropStoreSlot));
                if (m_propActive > 0u) m_propActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t propSetValue(
        uint32_t pid, uint64_t handle, const uint8_t guid[16], uint32_t propId,
        uint32_t vt, uint32_t u32Val, const char* strVal
    ) noexcept {
        IrqTicketGuard g(m_lock);
        auto* s = findPropStoreLocked(pid, handle);
        if (!s) return 6u;
        for (size_t i = 0u; i < MAX_PROPS_PER_STR; ++i) {
            if (s->entries[i].inUse && s->entries[i].pid == propId && std::memcmp(s->entries[i].guid, guid, 16u) == 0) {
                s->entries[i].vt     = vt;
                s->entries[i].u32Val = u32Val;
                copyAscii(s->entries[i].strVal, strVal, sizeof(s->entries[i].strVal));
                m_propSetsTotal++;
                return 0u;
            }
        }
        for (size_t i = 0u; i < MAX_PROPS_PER_STR; ++i) {
            if (!s->entries[i].inUse) {
                auto& e = s->entries[i];
                std::memset(&e, 0, sizeof(e));
                e.inUse  = true;
                std::memcpy(e.guid, guid, 16u);
                e.pid    = propId;
                e.vt     = vt;
                e.u32Val = u32Val;
                copyAscii(e.strVal, strVal, sizeof(e.strVal));
                s->count++;
                m_propSetsTotal++;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t propGetValue(
        uint32_t pid, uint64_t handle, const uint8_t guid[16], uint32_t propId,
        uint32_t& outVt, uint32_t& outU32, char* outStr, size_t strCap
    ) noexcept {
        outVt = 0u; outU32 = 0u;
        if (outStr && strCap) outStr[0] = '\0';
        IrqTicketGuard g(m_lock);
        const auto* s = findPropStoreLocked(pid, handle);
        if (!s) return 6u;
        for (size_t i = 0u; i < MAX_PROPS_PER_STR; ++i) {
            if (s->entries[i].inUse && s->entries[i].pid == propId && std::memcmp(s->entries[i].guid, guid, 16u) == 0) {
                outVt  = s->entries[i].vt;
                outU32 = s->entries[i].u32Val;
                if (outStr && strCap) copyAscii(outStr, s->entries[i].strVal, strCap);
                return 0u;
            }
        }
        return 0u; // VT_EMPTY (0) when key absent (authentic IPropertyStore::GetValue!)
    }

    uint32_t propGetCount(uint32_t pid, uint64_t handle, uint32_t& outCount) noexcept {
        outCount = 0u;
        IrqTicketGuard g(m_lock);
        const auto* s = findPropStoreLocked(pid, handle);
        if (!s) return 6u;
        outCount = s->count;
        return 0u;
    }

    uint32_t propGetAt(uint32_t pid, uint64_t handle, uint32_t idx, uint8_t outGuid[16], uint32_t& outPid) noexcept {
        std::memset(outGuid, 0, 16u);
        outPid = 0u;
        IrqTicketGuard g(m_lock);
        const auto* s = findPropStoreLocked(pid, handle);
        if (!s) return 6u;
        uint32_t seen = 0u;
        for (size_t i = 0u; i < MAX_PROPS_PER_STR; ++i) {
            if (!s->entries[i].inUse) continue;
            if (seen == idx) {
                std::memcpy(outGuid, s->entries[i].guid, 16u);
                outPid = s->entries[i].pid;
                return 0u;
            }
            ++seen;
        }
        return 87u;
    }

    uint32_t propCommit(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        auto* s = findPropStoreLocked(pid, handle);
        if (!s) return 6u;
        s->commitCount++;
        m_propCommitsTotal++;
        return 0u;
    }

    // ========================================================================
    // 2. Windows Error Reporting (wer.dll 60th, Handle Tag 0x94000000)
    // ========================================================================

    uint32_t werCreate(uint32_t pid, const char* eventType, uint32_t repType, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        if (!eventType || !eventType[0]) return 87u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_WER_REPORTS; ++i) {
            if (!m_werReports[i].inUse) {
                auto& r = m_werReports[i];
                std::memset(&r, 0, sizeof(r));
                r.inUse    = true;
                r.handle   = micant::abi::MICA_WER_HANDLE_TAG | static_cast<uint64_t>(m_nextWerId++);
                r.ownerPid = pid;
                r.repType  = repType;
                copyAscii(r.eventType, eventType, sizeof(r.eventType));
                m_werOpened++;
                m_werActive++;
                outHandle = r.handle;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t werSetParam(uint32_t pid, uint64_t handle, uint32_t paramId, const char* name, const char* val) noexcept {
        if (paramId >= 10u || !val) return 87u;
        IrqTicketGuard g(m_lock);
        auto* r = findWerLocked(pid, handle);
        if (!r) return 6u;
        copyAscii(r->paramNames[paramId], name ? name : "", sizeof(r->paramNames[paramId]));
        copyAscii(r->paramValues[paramId], val, sizeof(r->paramValues[paramId]));
        r->paramMask |= (1u << paramId);
        return 0u;
    }

    uint32_t werAddDump(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        auto* r = findWerLocked(pid, handle);
        if (!r) return 6u;
        r->dumpCount++;
        return 0u;
    }

    uint32_t werSubmit(uint32_t pid, uint64_t handle, uint32_t consent, uint32_t& outResult) noexcept {
        outResult = 0u;
        IrqTicketGuard g(m_lock);
        auto* r = findWerLocked(pid, handle);
        if (!r) return 6u;
        r->submitted    = true;
        // WerConsentApproved(2)/AlwaysPrompt(1) -> WerReportUploaded(2); WerConsentDenied(3) -> WerReportDisabled(5)
        r->submitResult = (consent == 3u) ? 5u : 2u;
        m_werSubmitted++;
        outResult = r->submitResult;
        return 0u;
    }

    bool werClose(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_WER_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_WER_REPORTS; ++i) {
            if (m_werReports[i].inUse && m_werReports[i].handle == handle && (pid == 4u || m_werReports[i].ownerPid == pid)) {
                std::memset(&m_werReports[i], 0, sizeof(WerReportSlot));
                if (m_werActive > 0u) m_werActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t werRegisterMemBlk(uint32_t pid, uint64_t addr, uint32_t sz) noexcept {
        if (addr == 0ULL || sz == 0u || sz > 65536u) return 87u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_WER_MEMBLKS; ++i) {
            if (m_werMemBlks[i].inUse && m_werMemBlks[i].ownerPid == pid && m_werMemBlks[i].addr == addr) {
                m_werMemBlks[i].size = sz;
                return 0u;
            }
        }
        for (size_t i = 0u; i < MAX_WER_MEMBLKS; ++i) {
            if (!m_werMemBlks[i].inUse) {
                m_werMemBlks[i] = WerMemBlkSlot{ true, pid, addr, sz };
                m_werMemActive++;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t werUnregisterMemBlk(uint32_t pid, uint64_t addr) noexcept {
        if (addr == 0ULL) return 87u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_WER_MEMBLKS; ++i) {
            if (m_werMemBlks[i].inUse && m_werMemBlks[i].ownerPid == pid && m_werMemBlks[i].addr == addr) {
                m_werMemBlks[i] = WerMemBlkSlot{};
                if (m_werMemActive > 0u) m_werMemActive--;
                return 0u;
            }
        }
        return 2u;
    }

    // ========================================================================
    // 3. CryptoAPI Network Retrieval & Cache (cryptnet.dll 61st)
    // ========================================================================

    uint32_t cryptNetRetrieve(
        const char* url, uint32_t oidKind, uint32_t flags,
        uint8_t* outBuf, uint32_t outCap, uint32_t& outLen, uint32_t& outCacheHit
    ) noexcept {
        outLen = 0u; outCacheHit = 0u;
        if (!url || !url[0]) return 87u;
        IrqTicketGuard g(m_lock);
        m_cnetRetrievals++;

        bool bypassCache = (flags & 0x00000004u) != 0u; // CRYPT_WIRE_ONLY_RETRIEVAL
        if (!bypassCache) {
            for (size_t i = 0u; i < MAX_CNET_CACHE; ++i) {
                if (m_cnetCache[i].inUse && m_cnetCache[i].oidKind == oidKind && eqIgnoreCase(m_cnetCache[i].url, url)) {
                    m_cnetCacheHits++;
                    outCacheHit = 1u;
                    outLen = m_cnetCache[i].derLen;
                    if (outBuf && outCap >= outLen) {
                        std::memcpy(outBuf, m_cnetCache[i].derBytes, outLen);
                        return 0u;
                    }
                    return 122u;
                }
            }
        }

        // Synthesize deterministic ASN.1 DER SEQUENCE payload encoding OID kind + FNV-1a URL hash
        uint32_t h = 2166136261u;
        for (size_t i = 0u; url[i]; ++i) h = (h ^ static_cast<uint8_t>(url[i])) * 16777619u;
        uint8_t der[48]{};
        der[0] = 0x30u; // ASN.1 SEQUENCE
        der[1] = 30u;   // content length = 30 -> total 32 bytes
        der[2] = 0x02u; der[3] = 0x01u; der[4] = static_cast<uint8_t>(oidKind & 0xFFu); // INTEGER oidKind
        der[5] = 0x04u; der[6] = 0x04u; // OCTET STRING 4B URL hash
        der[7]  = static_cast<uint8_t>((h >> 24) & 0xFFu);
        der[8]  = static_cast<uint8_t>((h >> 16) & 0xFFu);
        der[9]  = static_cast<uint8_t>((h >> 8)  & 0xFFu);
        der[10] = static_cast<uint8_t>(h & 0xFFu);
        der[11] = 0x16u; der[12] = 19u; // IA5String "MicaNT-CryptNet-M87"
        static constexpr const char kTag[] = "MicaNT-CryptNet-M87";
        std::memcpy(der + 13, kTag, 19u);
        uint32_t derLen = 32u;

        // Cache into free or matching slot
        size_t slotIdx = MAX_CNET_CACHE;
        for (size_t i = 0u; i < MAX_CNET_CACHE; ++i) {
            if (m_cnetCache[i].inUse && m_cnetCache[i].oidKind == oidKind && eqIgnoreCase(m_cnetCache[i].url, url)) {
                slotIdx = i; break;
            }
            if (!m_cnetCache[i].inUse && slotIdx == MAX_CNET_CACHE) slotIdx = i;
        }
        if (slotIdx == MAX_CNET_CACHE) slotIdx = 0u;
        m_cnetCache[slotIdx].inUse   = true;
        m_cnetCache[slotIdx].oidKind = oidKind;
        m_cnetCache[slotIdx].derLen  = derLen;
        copyAscii(m_cnetCache[slotIdx].url, url, sizeof(m_cnetCache[slotIdx].url));
        std::memcpy(m_cnetCache[slotIdx].derBytes, der, derLen);

        outLen = derLen;
        if (outBuf && outCap >= derLen) {
            std::memcpy(outBuf, der, derLen);
            return 0u;
        }
        return 122u;
    }

    uint32_t cryptNetFlushCache(const char* optUrl, uint32_t& outFlushed) noexcept {
        outFlushed = 0u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_CNET_CACHE; ++i) {
            if (!m_cnetCache[i].inUse) continue;
            if (!optUrl || !optUrl[0] || eqIgnoreCase(m_cnetCache[i].url, optUrl)) {
                m_cnetCache[i] = CNetCacheSlot{};
                outFlushed++;
            }
        }
        m_cnetFlushes++;
        return 0u;
    }

    // ========================================================================
    // 4. Active Accessibility / MSAA (oleacc.dll 62nd, Handle Tag 0x96000000)
    // ========================================================================

    uint32_t accCreate(uint32_t pid, uint64_t hwnd, uint32_t idObject, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_OLEACC_OBJS; ++i) {
            if (!m_oleAccs[i].inUse) {
                auto& a = m_oleAccs[i];
                std::memset(&a, 0, sizeof(a));
                a.inUse      = true;
                a.handle     = micant::abi::MICA_OLEACC_HANDLE_TAG | static_cast<uint64_t>(m_nextAccId++);
                a.hwnd       = hwnd;
                a.ownerPid   = pid;
                a.idObject   = idObject;
                a.role       = (idObject == 0xFFFFFFFCu /*OBJID_CLIENT*/) ? 10u /*ROLE_SYSTEM_CLIENT*/ : 9u /*ROLE_SYSTEM_WINDOW*/;
                a.state      = 0x00100000u; // STATE_SYSTEM_FOCUSABLE
                a.childCount = 0u;
                copyAscii(a.name, "MicaNT Accessible Surface", sizeof(a.name));
                m_accOpened++;
                m_accActive++;
                outHandle = a.handle;
                return 0u;
            }
        }
        return 8u;
    }

    bool accClose(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_OLEACC_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_OLEACC_OBJS; ++i) {
            if (m_oleAccs[i].inUse && m_oleAccs[i].handle == handle && (pid == 4u || m_oleAccs[i].ownerPid == pid)) {
                std::memset(&m_oleAccs[i], 0, sizeof(OleAccSlot));
                if (m_accActive > 0u) m_accActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t accSetProp(uint32_t pid, uint64_t handle, uint32_t kind, uint32_t u32Val, const char* strVal) noexcept {
        IrqTicketGuard g(m_lock);
        auto* a = findAccLocked(pid, handle);
        if (!a) return 6u;
        if (kind == 1u) copyAscii(a->name, strVal ? strVal : "", sizeof(a->name));
        else if (kind == 2u) copyAscii(a->value, strVal ? strVal : "", sizeof(a->value));
        else if (kind == 3u) a->role = u32Val;
        else if (kind == 4u) a->state = u32Val;
        else return 87u;
        m_accPropUpdates++;
        return 0u;
    }

    uint32_t accGetProp(uint32_t pid, uint64_t handle, uint32_t kind, uint32_t& outU32, char* outStr, size_t strCap) noexcept {
        outU32 = 0u;
        if (outStr && strCap) outStr[0] = '\0';
        IrqTicketGuard g(m_lock);
        const auto* a = findAccLocked(pid, handle);
        if (!a) return 6u;
        if (kind == 1u) { if (outStr && strCap) copyAscii(outStr, a->name, strCap); return 0u; }
        if (kind == 2u) { if (outStr && strCap) copyAscii(outStr, a->value, strCap); return 0u; }
        if (kind == 3u) { outU32 = a->role; return 0u; }
        if (kind == 4u) { outU32 = a->state; return 0u; }
        if (kind == 5u) { outU32 = a->childCount; return 0u; }
        return 87u;
    }

    // ========================================================================
    // 5. Per-PID 4-Point Exit/Crash Auto-Reclamation & Telemetry
    // ========================================================================

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u || pid == 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_PROP_STORES; ++i) {
            if (m_propStores[i].inUse && m_propStores[i].ownerPid == pid) {
                std::memset(&m_propStores[i], 0, sizeof(PropStoreSlot));
                if (m_propActive > 0u) m_propActive--;
                m_propReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_WER_REPORTS; ++i) {
            if (m_werReports[i].inUse && m_werReports[i].ownerPid == pid) {
                std::memset(&m_werReports[i], 0, sizeof(WerReportSlot));
                if (m_werActive > 0u) m_werActive--;
                m_werReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_WER_MEMBLKS; ++i) {
            if (m_werMemBlks[i].inUse && m_werMemBlks[i].ownerPid == pid) {
                m_werMemBlks[i] = WerMemBlkSlot{};
                if (m_werMemActive > 0u) m_werMemActive--;
            }
        }
        for (size_t i = 0u; i < MAX_OLEACC_OBJS; ++i) {
            if (m_oleAccs[i].inUse && m_oleAccs[i].ownerPid == pid) {
                std::memset(&m_oleAccs[i], 0, sizeof(OleAccSlot));
                if (m_accActive > 0u) m_accActive--;
                m_accReclaimed++;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaM87Telemetry& out, uint32_t wdkCalls, uint32_t apiSetCnt) const noexcept {
        std::memset(&out, 0, sizeof(out));
        out.magic               = micant::abi::MICA_M87_MAGIC;
        out.propStoresOpened    = m_propOpened;
        out.propStoresActive    = m_propActive;
        out.propStoresReclaimed = m_propReclaimed;
        out.propSetsTotal       = m_propSetsTotal;
        out.propCommitsTotal    = m_propCommitsTotal;
        out.werReportsOpened    = m_werOpened;
        out.werReportsActive    = m_werActive;
        out.werReportsReclaimed = m_werReclaimed;
        out.werReportsSubmitted = m_werSubmitted;
        out.werMemBlocksActive  = m_werMemActive;
        out.cryptNetRetrievals  = m_cnetRetrievals;
        out.cryptNetCacheHits   = m_cnetCacheHits;
        out.cryptNetFlushes     = m_cnetFlushes;
        out.oleAccObjsOpened    = m_accOpened;
        out.oleAccObjsActive    = m_accActive;
        out.oleAccObjsReclaimed = m_accReclaimed;
        out.oleAccPropUpdates   = m_accPropUpdates;
        out.apOpsTotal          = __atomic_load_n(&m_apOpsTotal, __ATOMIC_ACQUIRE);
        out.wdkAvlTimeCalls     = wdkCalls;
        out.wdkExportCount      = 328u;
        out.knownDllCount       = 62u;
        out.apiSetCount         = apiSetCnt;
    }

private:
    static char toLower(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }
    static bool eqIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLower(*a) != toLower(*b)) return false;
            ++a; ++b;
        }
        return *a == *b;
    }
    static void copyAscii(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    PropStoreSlot* findPropStoreLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_PROP_STORES; ++i) {
            if (m_propStores[i].inUse && m_propStores[i].handle == handle && (pid == 4u || m_propStores[i].ownerPid == pid)) {
                return &m_propStores[i];
            }
        }
        return nullptr;
    }
    WerReportSlot* findWerLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_WER_REPORTS; ++i) {
            if (m_werReports[i].inUse && m_werReports[i].handle == handle && (pid == 4u || m_werReports[i].ownerPid == pid)) {
                return &m_werReports[i];
            }
        }
        return nullptr;
    }
    OleAccSlot* findAccLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_OLEACC_OBJS; ++i) {
            if (m_oleAccs[i].inUse && m_oleAccs[i].handle == handle && (pid == 4u || m_oleAccs[i].ownerPid == pid)) {
                return &m_oleAccs[i];
            }
        }
        return nullptr;
    }

    mutable micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool          m_initialized{false};
    PropStoreSlot m_propStores[MAX_PROP_STORES]{};
    WerReportSlot m_werReports[MAX_WER_REPORTS]{};
    WerMemBlkSlot m_werMemBlks[MAX_WER_MEMBLKS]{};
    CNetCacheSlot m_cnetCache[MAX_CNET_CACHE]{};
    OleAccSlot    m_oleAccs[MAX_OLEACC_OBJS]{};

    uint32_t m_nextPropId{1u};
    uint32_t m_nextWerId{1u};
    uint32_t m_nextAccId{1u};

    uint32_t m_propOpened{0u};
    uint32_t m_propActive{0u};
    uint32_t m_propReclaimed{0u};
    uint32_t m_propSetsTotal{0u};
    uint32_t m_propCommitsTotal{0u};
    uint32_t m_werOpened{0u};
    uint32_t m_werActive{0u};
    uint32_t m_werReclaimed{0u};
    uint32_t m_werSubmitted{0u};
    uint32_t m_werMemActive{0u};
    uint32_t m_cnetRetrievals{0u};
    uint32_t m_cnetCacheHits{0u};
    uint32_t m_cnetFlushes{0u};
    uint32_t m_accOpened{0u};
    uint32_t m_accActive{0u};
    uint32_t m_accReclaimed{0u};
    uint32_t m_accPropUpdates{0u};
    uint32_t m_apOpsTotal{0u};
};

} // namespace micant::km::propsys_wer_cryptnet_oleacc87_baremetal
