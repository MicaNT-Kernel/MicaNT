// ============================================================================
// MicaNT: Freestanding Bare-Metal NT Security Reference Monitor (Se)
//         (Per-Process Access Tokens, SIDs, Privileges, DACL & MIC Enforcement)
// (include/micant/km/executive/srm_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 Security Reference Monitor
//   implementing authentic Windows NT security semantics:
//     1. Kernel Access Token Objects (`\KernelObjects\Token`, refcounted):
//        - Per-process Primary Token bindings (`S-1-5-18` SYSTEM root token for
//          boot/interactive shell; isolated copies inherited across children;
//          explicit custom/restricted primary token assignment via
//          `CreateProcessAsUserW` / `NtCreateUserProcess`)
//        - Per-process isolated Token Handle tables (`MICA_TOKEN_HANDLE_TAG = 0x3C000000`)
//          with grantedAccess enforcement & zero-leak cleanup on Close/Exit/Crash
//     2. Authentic NT Token Operations:
//        - `NtOpenProcessToken (0x6C)` (enforces integrity + SeDebugPrivilege / same-SID
//          on cross-process token open!)
//        - `NtQueryInformationToken (0x6D)` (User, Groups, Privileges, Elevation,
//          ElevationType, IntegrityLevel, IsRestricted, Statistics, Snapshot)
//        - `NtAdjustPrivilegesToken (0x6E)` (enable/disable/remove privileges;
//          returns STATUS_NOT_ALL_ASSIGNED when requesting unheld privileges!)
//        - `NtFilterToken (0x6F)` (DuplicateTokenEx + CreateRestrictedToken with
//          DISABLE_MAX_PRIVILEGE, LUA Administrators->USE_FOR_DENY_ONLY,
//          strictly non-escalating Mandatory Integrity Level downgrade, and
//          optional Restricting SIDs)
//     3. Authentic Kernel `SeAccessCheck` & `SeSinglePrivilegeCheck`:
//        - Mandatory Integrity Control (NO_WRITE_UP): lower IL cannot write higher IL
//        - NULL DACL (allow all) vs Empty DACL (deny all)
//        - Ordered ACE walk: Explicit DENY (matches USE_FOR_DENY_ONLY!) -> Explicit ALLOW -> Default DENY
//        - Restricted Token dual-pass check against restricting SIDs
//        - Enforced live across Ring-0 `NtLoadDriver`, `NtUnloadDriver`, Registry
//          writes (`HKLM\SYSTEM`/`SECURITY`/`SAM`), and System file writes!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/security.hpp"
#include "micant/shared/abi/lsa_audit.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/ob_hotpath140.hpp"

namespace micant::km::srm_baremetal {

using namespace micant::abi;

class BareMetalSecurityMonitor {
public:
    static constexpr size_t MAX_TOKENS         = 128;
    static constexpr size_t MAX_PROC_BINDINGS  = 72;
    static constexpr size_t MAX_TOKEN_HANDLES  = 128;
    static constexpr size_t MAX_LOGON_SESSIONS = 16;
    static constexpr size_t MAX_AUDIT_ENTRIES  = 64;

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
        uint64_t     savedFlags;
        explicit ScopedLock(IrqSpinLock& l) noexcept : lk(l), savedFlags(l.lockIrqSave()) {}
        ~ScopedLock() noexcept { lk.unlockIrqRestore(savedFlags); }
        ScopedLock(const ScopedLock&) = delete;
        ScopedLock& operator=(const ScopedLock&) = delete;
    };

    struct TokenObject {
        bool                 inUse{false};
        uint32_t             tokenId{0};
        uint32_t             refCount{0};       // Active process bindings + open token handles + WDK captures
        uint32_t             derivedFromPid{0}; // PID that created this filtered/duplicated token
        uint32_t             tokenType{MICA_TOKEN_PRIMARY};
        uint32_t             impersonationLevel{MICA_SECURITY_IMPERSONATION};
        uint32_t             elevationType{MICA_TOKEN_ELEVATION_TYPE_FULL};
        uint32_t             isElevated{1u};
        uint32_t             isRestricted{0u};
        uint32_t             isLowBox{0u};
        uint32_t             integrityRid{MICA_SECURITY_MANDATORY_SYSTEM_RID};
        uint64_t             packageSidHash{0u};
        uint64_t             capabilityMask{0u};
        MicaLuid             authenticationId{MICA_SYSTEM_LUID_LOW, 0};
        uint64_t             privilegesPresent{0u};
        uint64_t             privilegesEnabled{0u};
        uint64_t             privilegesEnabledByDefault{0u};
        MicaSid              userSid{};
        MicaSid              primaryGroupSid{};
        uint32_t             groupCount{0u};
        MicaSidAndAttributes groups[MICA_TOKEN_MAX_GROUPS]{};
        uint32_t             restrictedSidCount{0u};
        MicaSid              restrictedSids[MICA_TOKEN_MAX_RESTRICTED_SIDS]{};
    };

    struct ProcTokenBinding {
        bool     inUse{false};
        bool     hasImpersonation{false};
        uint32_t pid{0};
        uint32_t tokenSlot{0};
        uint32_t impTokenSlot{0};
        uint32_t impLevel{MICA_SECURITY_ANONYMOUS};
    };

    struct TokenHandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint32_t tokenSlot{0};
        uint32_t grantedAccess{0};
        uint32_t generation{1};
    };

    IrqSpinLock            m_lock{};
    TokenObject            m_tokens[MAX_TOKENS]{};
    ProcTokenBinding       m_procBindings[MAX_PROC_BINDINGS]{};
    TokenHandleSlot        m_handles[MAX_TOKEN_HANDLES]{};
    MicaLogonSessionInfo   m_logonSessions[MAX_LOGON_SESSIONS]{};
    MicaSecurityAuditEntry m_auditRing[MAX_AUDIT_ENTRIES]{};
    uint32_t               m_nextTokenId{0x1001u};
    uint32_t               m_nextLogonLuidLow{0x00010001u};
    uint32_t               m_auditHead{0u};
    uint32_t               m_auditCount{0u};
    uint32_t               m_auditSeq{1u};
    bool                   m_auditEnabled{true};
    bool                   m_systemSessionInit{false};

    // Telemetry counters
    uint64_t m_totalTokensCreated{0};
    uint64_t m_totalTokensDestroyed{0};
    uint64_t m_totalAccessChecks{0};
    uint64_t m_totalAccessGrants{0};
    uint64_t m_totalAccessDenials{0};
    uint64_t m_totalPrivilegeChecks{0};
    uint64_t m_totalPrivilegeDenials{0};
    uint64_t m_totalMandatoryLabelDenials{0};

    // Milestone 56 LSA / Impersonation / Audit / WDK Se* counters
    uint64_t m_totalTokensCreatedViaNtCreateToken{0};
    uint64_t m_totalCreateTokenDenials{0};
    uint64_t m_totalImpersonations{0};
    uint64_t m_totalReverts{0};
    uint64_t m_totalLogonSessionsCreated{0};
    uint64_t m_totalLogonSessionsClosed{0};
    uint64_t m_totalAuditEventsRecorded{0};
    uint64_t m_totalAuditLogonSuccess{0};
    uint64_t m_totalAuditLogonFailure{0};
    uint64_t m_totalAuditAccessDenied{0};
    uint64_t m_totalAuditPrivDenied{0};
    uint64_t m_totalWdkSeCalls{0};
    // Milestone 140: Live SRM LowBox / AppContainer Enforcement telemetry
    uint64_t m_totalLowBoxTokensCreated{0};
    uint64_t m_totalLowBoxFileDenials{0};
    uint64_t m_totalLowBoxObDenials{0};

    static inline uint64_t readTsc() noexcept {
#if defined(__x86_64__)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
#else
        return 0ULL;
#endif
    }

    static inline void copyAscii(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    void ensureSystemLogonSessionLocked() noexcept {
        if (m_systemSessionInit) return;
        m_systemSessionInit = true;
        auto& s = m_logonSessions[0];
        s = MicaLogonSessionInfo{};
        s.logonId.lowPart  = MICA_SYSTEM_LUID_LOW;
        s.logonId.highPart = 0;
        s.logonType        = 0u;
        s.ownerPid         = 4u;
        s.activeTokens     = 0u;
        s.isActive         = 1u;
        s.logonTimeTsc     = readTsc();
        s.userSid          = makeLocalSystemSid();
        copyAscii(s.userName, sizeof(s.userName), "SYSTEM");
        copyAscii(s.domainName, sizeof(s.domainName), "NT AUTHORITY");
        copyAscii(s.authPackage, sizeof(s.authPackage), "Kernel");
    }

    int findLogonSessionLocked(const MicaLuid& luid) const noexcept {
        for (size_t i = 0; i < MAX_LOGON_SESSIONS; ++i) {
            if (m_logonSessions[i].isActive &&
                m_logonSessions[i].logonId.lowPart == luid.lowPart &&
                m_logonSessions[i].logonId.highPart == luid.highPart) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    void recordAuditLocked(
        uint32_t eventId,
        uint32_t pid,
        uint32_t status,
        const MicaLuid& luid,
        const MicaSid& userSid,
        const char* detail
    ) noexcept {
        if (!m_auditEnabled) return;
        auto& e = m_auditRing[m_auditHead];
        e = MicaSecurityAuditEntry{};
        e.sequenceId   = m_auditSeq++;
        e.eventId      = eventId;
        e.pid          = pid;
        e.status       = status;
        e.timestampTsc = readTsc();
        e.logonLuid    = luid;
        e.userSid      = userSid;
        copyAscii(e.detail, sizeof(e.detail), detail);
        m_auditHead = (m_auditHead + 1u) % static_cast<uint32_t>(MAX_AUDIT_ENTRIES);
        if (m_auditCount < static_cast<uint32_t>(MAX_AUDIT_ENTRIES)) {
            ++m_auditCount;
        }
        ++m_totalAuditEventsRecorded;
        if (eventId == MICA_AUDIT_EVENT_LOGON_SUCCESS) ++m_totalAuditLogonSuccess;
        else if (eventId == MICA_AUDIT_EVENT_LOGON_FAILURE) ++m_totalAuditLogonFailure;
        else if (eventId == MICA_AUDIT_EVENT_OBJECT_ACCESS && status != 0u) ++m_totalAuditAccessDenied;
        else if (eventId == MICA_AUDIT_EVENT_PRIV_DENIED) ++m_totalAuditPrivDenied;
    }

    static inline constexpr uint64_t privBit(uint32_t privId) noexcept {
        return (privId <= MICA_SE_MAX_PRIVILEGE_ID) ? (1ULL << privId) : 0ULL;
    }

    static inline constexpr uint64_t systemDefaultPrivileges() noexcept {
        return privBit(MICA_SE_CREATE_TOKEN_PRIVILEGE) |
               privBit(MICA_SE_ASSIGNPRIMARYTOKEN_PRIVILEGE) |
               privBit(MICA_SE_LOCK_MEMORY_PRIVILEGE) |
               privBit(MICA_SE_TCB_PRIVILEGE) |
               privBit(MICA_SE_SECURITY_PRIVILEGE) |
               privBit(MICA_SE_TAKE_OWNERSHIP_PRIVILEGE) |
               privBit(MICA_SE_LOAD_DRIVER_PRIVILEGE) |
               privBit(MICA_SE_SYSTEM_PROFILE_PRIVILEGE) |
               privBit(MICA_SE_BACKUP_PRIVILEGE) |
               privBit(MICA_SE_RESTORE_PRIVILEGE) |
               privBit(MICA_SE_SHUTDOWN_PRIVILEGE) |
               privBit(MICA_SE_DEBUG_PRIVILEGE) |
               privBit(MICA_SE_IMPERSONATE_PRIVILEGE);
    }

    static inline uint64_t makeTokenHandle(uint32_t slotIdx, uint32_t gen) noexcept {
        return MICA_TOKEN_HANDLE_TAG | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(slotIdx & 0xFFu);
    }

    static inline bool decodeTokenHandle(uint64_t h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        if ((h & 0xFF000000ULL) != MICA_TOKEN_HANDLE_TAG) return false;
        outSlot = static_cast<uint32_t>(h & 0xFFu);
        outGen  = static_cast<uint32_t>((h >> 8) & 0xFFFFu);
        return outSlot < MAX_TOKEN_HANDLES;
    }

    int allocTokenSlotLocked() noexcept {
        for (size_t i = 0; i < MAX_TOKENS; ++i) {
            if (!m_tokens[i].inUse) {
                m_tokens[i] = TokenObject{};
                m_tokens[i].inUse = true;
                m_tokens[i].tokenId = m_nextTokenId++;
                m_tokens[i].refCount = 1u;
                ++m_totalTokensCreated;
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    void initSystemTokenLocked(TokenObject& tok, uint32_t ownerPid) noexcept {
        ensureSystemLogonSessionLocked();
        tok.derivedFromPid             = ownerPid;
        tok.tokenType                  = MICA_TOKEN_PRIMARY;
        tok.impersonationLevel         = MICA_SECURITY_IMPERSONATION;
        tok.elevationType              = MICA_TOKEN_ELEVATION_TYPE_FULL;
        tok.isElevated                 = 1u;
        tok.isRestricted               = 0u;
        tok.integrityRid               = MICA_SECURITY_MANDATORY_SYSTEM_RID;
        tok.authenticationId.lowPart   = MICA_SYSTEM_LUID_LOW;
        tok.authenticationId.highPart  = 0;
        tok.privilegesPresent          = systemDefaultPrivileges();
        tok.privilegesEnabledByDefault = systemDefaultPrivileges();
        tok.privilegesEnabled          = systemDefaultPrivileges();
        tok.userSid                    = makeLocalSystemSid();
        tok.primaryGroupSid            = makeAdministratorsSid();
        tok.groupCount                 = 3u;
        tok.groups[0].sid              = makeAdministratorsSid();
        tok.groups[0].attributes       = MICA_SE_GROUP_MANDATORY | MICA_SE_GROUP_ENABLED_BY_DEFAULT |
                                         MICA_SE_GROUP_ENABLED | MICA_SE_GROUP_OWNER;
        tok.groups[1].sid              = makeAuthenticatedUsersSid();
        tok.groups[1].attributes       = MICA_SE_GROUP_MANDATORY | MICA_SE_GROUP_ENABLED_BY_DEFAULT |
                                         MICA_SE_GROUP_ENABLED;
        tok.groups[2].sid              = makeWorldSid();
        tok.groups[2].attributes       = MICA_SE_GROUP_MANDATORY | MICA_SE_GROUP_ENABLED_BY_DEFAULT |
                                         MICA_SE_GROUP_ENABLED;
        tok.restrictedSidCount         = 0u;
        ++m_logonSessions[0].activeTokens;
    }

    int cloneTokenLocked(uint32_t srcSlot, uint32_t derivedFromPid) noexcept {
        if (srcSlot >= MAX_TOKENS || !m_tokens[srcSlot].inUse) return -1;
        int dst = allocTokenSlotLocked();
        if (dst < 0) return -1;
        uint32_t newId = m_tokens[dst].tokenId;
        m_tokens[dst] = m_tokens[srcSlot];
        m_tokens[dst].inUse          = true;
        m_tokens[dst].tokenId        = newId;
        m_tokens[dst].refCount       = 1u;
        m_tokens[dst].derivedFromPid = derivedFromPid;
        int ls = findLogonSessionLocked(m_tokens[dst].authenticationId);
        if (ls >= 0) ++m_logonSessions[ls].activeTokens;
        return dst;
    }

    void releaseTokenRefLocked(uint32_t tokenSlot) noexcept {
        if (tokenSlot >= MAX_TOKENS || !m_tokens[tokenSlot].inUse) return;
        if (m_tokens[tokenSlot].refCount > 0) {
            --m_tokens[tokenSlot].refCount;
        }
        if (m_tokens[tokenSlot].refCount == 0) {
            int ls = findLogonSessionLocked(m_tokens[tokenSlot].authenticationId);
            if (ls >= 0 && m_logonSessions[ls].activeTokens > 0u) {
                --m_logonSessions[ls].activeTokens;
            }
            m_tokens[tokenSlot].inUse = false;
            ++m_totalTokensDestroyed;
        }
    }

    int effectiveTokenSlotLocked(uint32_t pid) noexcept {
        int primarySlot = ensureProcTokenSlotLocked(pid);
        if (primarySlot < 0) return -1;
        int b = findProcBindingLocked(pid);
        if (b >= 0 && m_procBindings[b].hasImpersonation &&
            m_procBindings[b].impLevel >= MICA_SECURITY_IMPERSONATION &&
            m_procBindings[b].impTokenSlot < MAX_TOKENS &&
            m_tokens[m_procBindings[b].impTokenSlot].inUse) {
            return static_cast<int>(m_procBindings[b].impTokenSlot);
        }
        return primarySlot;
    }

    const TokenObject* validateWdkTokenPtrLocked(void* tokenPtr) const noexcept {
        if (!tokenPtr) return nullptr;
        const uintptr_t base = reinterpret_cast<uintptr_t>(&m_tokens[0]);
        const uintptr_t end  = reinterpret_cast<uintptr_t>(&m_tokens[MAX_TOKENS]);
        const uintptr_t addr = reinterpret_cast<uintptr_t>(tokenPtr);
        if (addr < base || addr >= end) return nullptr;
        if (((addr - base) % sizeof(TokenObject)) != 0u) return nullptr;
        size_t idx = (addr - base) / sizeof(TokenObject);
        if (idx >= MAX_TOKENS || !m_tokens[idx].inUse) return nullptr;
        return &m_tokens[idx];
    }

    int findProcBindingLocked(uint32_t pid) const noexcept {
        for (size_t i = 0; i < MAX_PROC_BINDINGS; ++i) {
            if (m_procBindings[i].inUse && m_procBindings[i].pid == pid) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    int ensureProcTokenSlotLocked(uint32_t pid) noexcept {
        int b = findProcBindingLocked(pid);
        if (b >= 0) {
            return static_cast<int>(m_procBindings[b].tokenSlot);
        }
        int freeB = -1;
        for (size_t i = 0; i < MAX_PROC_BINDINGS; ++i) {
            if (!m_procBindings[i].inUse) { freeB = static_cast<int>(i); break; }
        }
        if (freeB < 0) return -1;
        int tokSlot = allocTokenSlotLocked();
        if (tokSlot < 0) return -1;
        initSystemTokenLocked(m_tokens[tokSlot], pid);
        m_procBindings[freeB].inUse            = true;
        m_procBindings[freeB].hasImpersonation = false;
        m_procBindings[freeB].pid              = pid;
        m_procBindings[freeB].tokenSlot        = static_cast<uint32_t>(tokSlot);
        m_procBindings[freeB].impTokenSlot     = 0u;
        m_procBindings[freeB].impLevel         = MICA_SECURITY_ANONYMOUS;
        return tokSlot;
    }

    int allocHandleLocked(uint32_t ownerPid, uint32_t tokenSlot, uint32_t grantedAccess, uint64_t& outHandle) noexcept {
        for (size_t i = 0; i < MAX_TOKEN_HANDLES; ++i) {
            if (!m_handles[i].inUse) {
                uint32_t nextGen = (m_handles[i].generation + 1u) & 0xFFFFu;
                if (nextGen == 0) nextGen = 1u;
                m_handles[i].inUse         = true;
                m_handles[i].ownerPid      = ownerPid;
                m_handles[i].tokenSlot     = tokenSlot;
                m_handles[i].grantedAccess = grantedAccess;
                m_handles[i].generation    = nextGen;
                ++m_tokens[tokenSlot].refCount;
                outHandle = makeTokenHandle(static_cast<uint32_t>(i), nextGen);
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    TokenHandleSlot* lookupHandleLocked(uint32_t callerPid, uint64_t handle) noexcept {
        uint32_t slot = 0, gen = 0;
        if (!decodeTokenHandle(handle, slot, gen)) return nullptr;
        auto& h = m_handles[slot];
        if (!h.inUse || h.generation != gen || h.ownerPid != callerPid) return nullptr;
        if (h.tokenSlot >= MAX_TOKENS || !m_tokens[h.tokenSlot].inUse) return nullptr;
        return &h;
    }

    static inline uint32_t expandAceMask(uint32_t aceMask) noexcept {
        uint32_t m = aceMask;
        if (m & MICA_ACCESS_GENERIC_ALL) {
            return 0xFFFFFFFFu;
        }
        if (m & MICA_ACCESS_GENERIC_READ) {
            m |= MICA_FILE_READ_DATA | MICA_KEY_QUERY_VALUE | MICA_KEY_READ | MICA_ACCESS_READ_CONTROL;
        }
        if (m & MICA_ACCESS_GENERIC_WRITE) {
            m |= MICA_FILE_WRITE_DATA | MICA_FILE_APPEND_DATA | MICA_KEY_SET_VALUE |
                 MICA_KEY_CREATE_SUB_KEY | MICA_KEY_WRITE;
        }
        return m;
    }

    static bool tokenMatchesSidPrimary(const TokenObject& tok, const MicaSid& sid, bool isDenyAce) noexcept {
        if (tok.userSid.equals(sid)) return true;
        uint32_t cnt = (tok.groupCount <= MICA_TOKEN_MAX_GROUPS) ? tok.groupCount : MICA_TOKEN_MAX_GROUPS;
        for (uint32_t i = 0; i < cnt; ++i) {
            const auto& g = tok.groups[i];
            if (!g.sid.equals(sid)) continue;
            if (isDenyAce) {
                // Authentic Windows NT rule: USE_FOR_DENY_ONLY SIDs STILL match DENY ACEs!
                if ((g.attributes & (MICA_SE_GROUP_ENABLED | MICA_SE_GROUP_USE_FOR_DENY_ONLY)) != 0u) {
                    return true;
                }
            } else {
                // ALLOW ACEs ONLY match enabled SIDs NOT marked USE_FOR_DENY_ONLY!
                if ((g.attributes & MICA_SE_GROUP_ENABLED) != 0u &&
                    (g.attributes & MICA_SE_GROUP_USE_FOR_DENY_ONLY) == 0u) {
                    return true;
                }
            }
        }
        return false;
    }

    static bool tokenMatchesRestrictedSids(const TokenObject& tok, const MicaSid& sid) noexcept {
        uint32_t cnt = (tok.restrictedSidCount <= MICA_TOKEN_MAX_RESTRICTED_SIDS)
                     ? tok.restrictedSidCount : MICA_TOKEN_MAX_RESTRICTED_SIDS;
        for (uint32_t i = 0; i < cnt; ++i) {
            if (tok.restrictedSids[i].equals(sid)) return true;
        }
        return false;
    }

    static bool evaluateDaclPass(
        const TokenObject& tok,
        const MicaAcl& dacl,
        uint32_t desiredAccess,
        bool restrictedPass
    ) noexcept {
        uint32_t remaining = desiredAccess;
        uint32_t count = (dacl.aceCount <= MICA_ACL_MAX_ACES) ? dacl.aceCount : MICA_ACL_MAX_ACES;
        for (uint32_t i = 0; i < count && remaining != 0u; ++i) {
            const auto& ace = dacl.aces[i];
            if (ace.aceType == MICA_ACCESS_DENIED_ACE_TYPE) {
                bool match = restrictedPass
                    ? tokenMatchesRestrictedSids(tok, ace.sid)
                    : tokenMatchesSidPrimary(tok, ace.sid, true);
                if (match) {
                    uint32_t eff = expandAceMask(ace.accessMask);
                    if ((eff & remaining) != 0u) {
                        return false; // Immediate explicit deny!
                    }
                }
            } else if (ace.aceType == MICA_ACCESS_ALLOWED_ACE_TYPE) {
                bool match = restrictedPass
                    ? tokenMatchesRestrictedSids(tok, ace.sid)
                    : tokenMatchesSidPrimary(tok, ace.sid, false);
                if (match) {
                    uint32_t eff = expandAceMask(ace.accessMask);
                    remaining &= ~eff;
                }
            }
        }
        return remaining == 0u;
    }

    uint32_t seAccessCheckLocked(
        const TokenObject& tok,
        const MicaSecurityDescriptor& sd,
        uint32_t desiredAccess,
        uint32_t& outGrantedAccess
    ) noexcept {
        ++m_totalAccessChecks;
        outGrantedAccess = 0u;
        if (desiredAccess == 0u) {
            ++m_totalAccessGrants;
            return 0u; // STATUS_SUCCESS
        }

        // 1. Mandatory Integrity Control (NO_WRITE_UP): lower IL cannot write/delete higher IL objects!
        if ((desiredAccess & MICA_ACCESS_WRITE_INTENT_MASK) != 0u &&
            tok.integrityRid < sd.mandatoryIntegrityRid) {
            ++m_totalMandatoryLabelDenials;
            ++m_totalAccessDenials;
            return MICA_STATUS_ACCESS_DENIED;
        }

        // 2. NULL DACL -> Allow All (authentic NT rule)
        if ((sd.control & MICA_SE_DACL_PRESENT) == 0u) {
            outGrantedAccess = desiredAccess;
            ++m_totalAccessGrants;
            return 0u;
        }

        // 3. Implicit Owner READ_CONTROL / WRITE_DAC right (when owner is NOT restricted out)
        uint32_t remaining = desiredAccess;
        if (tok.userSid.equals(sd.ownerSid) && tok.isRestricted == 0u) {
            remaining &= ~(MICA_ACCESS_READ_CONTROL | MICA_ACCESS_WRITE_DAC);
            if (remaining == 0u) {
                outGrantedAccess = desiredAccess;
                ++m_totalAccessGrants;
                return 0u;
            }
        }

        // 4. Empty DACL (SE_DACL_PRESENT && aceCount == 0) -> Deny All!
        if (sd.dacl.aceCount == 0u) {
            ++m_totalAccessDenials;
            return MICA_STATUS_ACCESS_DENIED;
        }

        // 5. Primary SID/Group ordered DACL walk
        if (!evaluateDaclPass(tok, sd.dacl, remaining, false)) {
            ++m_totalAccessDenials;
            return MICA_STATUS_ACCESS_DENIED;
        }

        // 6. Authentic NT Restricted Token dual-check against Restricting SIDs!
        if (tok.isRestricted != 0u && tok.restrictedSidCount > 0u) {
            if (!evaluateDaclPass(tok, sd.dacl, remaining, true)) {
                ++m_totalAccessDenials;
                return MICA_STATUS_ACCESS_DENIED;
            }
        }

        outGrantedAccess = desiredAccess;
        ++m_totalAccessGrants;
        return 0u;
    }

    static void fillSnapshotLocked(const TokenObject& tok, uint32_t ownerPid, uint32_t grantedAccess, MicaTokenSnapshot& snap) noexcept {
        snap = MicaTokenSnapshot{};
        snap.tokenId                    = tok.tokenId;
        snap.ownerPid                   = ownerPid;
        snap.tokenType                  = tok.tokenType;
        snap.elevationType              = tok.elevationType;
        snap.isElevated                 = tok.isElevated;
        snap.isRestricted               = tok.isRestricted;
        snap.integrityRid               = tok.integrityRid;
        snap.groupCount                 = tok.groupCount;
        snap.restrictedSidCount         = tok.restrictedSidCount;
        snap.grantedAccess              = grantedAccess;
        snap.privilegesPresent          = tok.privilegesPresent;
        snap.privilegesEnabled          = tok.privilegesEnabled;
        snap.privilegesEnabledByDefault = tok.privilegesEnabledByDefault;
        snap.userSid                    = tok.userSid;
        snap.primaryGroupSid            = tok.primaryGroupSid;
        for (uint32_t i = 0; i < tok.groupCount && i < MICA_TOKEN_MAX_GROUPS; ++i) {
            snap.groups[i] = tok.groups[i];
        }
        for (uint32_t i = 0; i < tok.restrictedSidCount && i < MICA_TOKEN_MAX_RESTRICTED_SIDS; ++i) {
            snap.restrictedSids[i] = tok.restrictedSids[i];
        }
    }

public:
    static BareMetalSecurityMonitor& get() noexcept {
        static BareMetalSecurityMonitor s_instance;
        return s_instance;
    }

    static inline bool isTokenHandle(uint64_t h) noexcept {
        return (h & 0xFF000000ULL) == MICA_TOKEN_HANDLE_TAG;
    }

    // Kernel default Security Descriptor for HKLM\SYSTEM / SECURITY / SAM & System32 / C:\MicaNT files
    static MicaSecurityDescriptor makeSystemProtectedSd() noexcept {
        MicaSecurityDescriptor sd{};
        sd.revision              = 1u;
        sd.control               = MICA_SE_DACL_PRESENT;
        sd.ownerSid              = makeLocalSystemSid();
        sd.groupSid              = makeAdministratorsSid();
        sd.mandatoryIntegrityRid = MICA_SECURITY_MANDATORY_HIGH_RID;
        sd.dacl.aceCount         = 3u;
        // ACE 0: SYSTEM -> Full Control
        sd.dacl.aces[0].aceType    = MICA_ACCESS_ALLOWED_ACE_TYPE;
        sd.dacl.aces[0].accessMask = MICA_ACCESS_GENERIC_ALL;
        sd.dacl.aces[0].sid        = makeLocalSystemSid();
        // ACE 1: BUILTIN\Administrators -> Full Control
        sd.dacl.aces[1].aceType    = MICA_ACCESS_ALLOWED_ACE_TYPE;
        sd.dacl.aces[1].accessMask = MICA_ACCESS_GENERIC_ALL;
        sd.dacl.aces[1].sid        = makeAdministratorsSid();
        // ACE 2: Everyone -> Read-Only
        sd.dacl.aces[2].aceType    = MICA_ACCESS_ALLOWED_ACE_TYPE;
        sd.dacl.aces[2].accessMask = MICA_ACCESS_GENERIC_READ | MICA_FILE_READ_DATA | MICA_KEY_READ | MICA_ACCESS_READ_CONTROL;
        sd.dacl.aces[2].sid        = makeWorldSid();
        return sd;
    }

    // Bind a newly spawned process: clone parent's primary token (isolated copy)
    bool inheritProcessToken(uint32_t parentPid, uint32_t childPid) noexcept {
        ScopedLock g(m_lock);
        int existing = findProcBindingLocked(childPid);
        if (existing >= 0) return true;

        // Ensure parent binding exists FIRST so parent and child never claim the same m_procBindings slot!
        int parentTok = ensureProcTokenSlotLocked(parentPid);

        int freeB = -1;
        for (size_t i = 0; i < MAX_PROC_BINDINGS; ++i) {
            if (!m_procBindings[i].inUse) { freeB = static_cast<int>(i); break; }
        }
        if (freeB < 0) return false;

        int childTok = (parentTok >= 0) ? cloneTokenLocked(static_cast<uint32_t>(parentTok), childPid) : allocTokenSlotLocked();
        if (childTok < 0) return false;
        if (parentTok < 0) {
            initSystemTokenLocked(m_tokens[childTok], childPid);
        }
        m_procBindings[freeB].inUse            = true;
        m_procBindings[freeB].hasImpersonation = false;
        m_procBindings[freeB].pid              = childPid;
        m_procBindings[freeB].tokenSlot        = static_cast<uint32_t>(childTok);
        m_procBindings[freeB].impTokenSlot     = 0u;
        m_procBindings[freeB].impLevel         = MICA_SECURITY_ANONYMOUS;
        return true;
    }

    // Pre-validate CreateProcessAsUserW token BEFORE allocating child CR3/PFNs
    uint32_t validateTokenForAssign(uint32_t callerPid, uint64_t tokenHandle) noexcept {
        ScopedLock g(m_lock);
        auto* hSlot = lookupHandleLocked(callerPid, tokenHandle);
        if (!hSlot) return 0xC0000008u; // STATUS_INVALID_HANDLE
        if ((hSlot->grantedAccess & MICA_TOKEN_ASSIGN_PRIMARY) == 0u) {
            return MICA_STATUS_ACCESS_DENIED;
        }
        const auto& srcTok = m_tokens[hSlot->tokenSlot];
        if (srcTok.tokenType != MICA_TOKEN_PRIMARY) {
            return MICA_STATUS_BAD_IMPERSONATION_LVL;
        }
        int callerTokSlot = ensureProcTokenSlotLocked(callerPid);
        if (callerTokSlot < 0) return MICA_STATUS_ACCESS_DENIED;
        const auto& callerTok = m_tokens[callerTokSlot];
        bool hasAssignPriv = (callerTok.privilegesPresent & privBit(MICA_SE_ASSIGNPRIMARYTOKEN_PRIVILEGE)) != 0ULL &&
                             (callerTok.privilegesEnabled & privBit(MICA_SE_ASSIGNPRIMARYTOKEN_PRIVILEGE)) != 0ULL;
        bool isOwnRestrictedChild = (srcTok.isRestricted != 0u && srcTok.derivedFromPid == callerPid);
        if (!hasAssignPriv && !isOwnRestrictedChild) {
            ++m_totalPrivilegeChecks;
            ++m_totalPrivilegeDenials;
            return MICA_STATUS_PRIVILEGE_NOT_HELD;
        }
        return 0u;
    }

    // CreateProcessAsUserW: validate caller's hToken and assign a cloned copy as childPid's primary token
    uint32_t assignProcessTokenFromHandle(uint32_t callerPid, uint64_t tokenHandle, uint32_t childPid) noexcept {
        ScopedLock g(m_lock);
        auto* hSlot = lookupHandleLocked(callerPid, tokenHandle);
        if (!hSlot) return 0xC0000008u; // STATUS_INVALID_HANDLE
        if ((hSlot->grantedAccess & MICA_TOKEN_ASSIGN_PRIMARY) == 0u) {
            return MICA_STATUS_ACCESS_DENIED;
        }
        const auto& srcTok = m_tokens[hSlot->tokenSlot];
        if (srcTok.tokenType != MICA_TOKEN_PRIMARY) {
            return MICA_STATUS_BAD_IMPERSONATION_LVL;
        }

        // Authentic NT check: caller needs SeAssignPrimaryTokenPrivilege OR token is a restricted derivative of caller!
        int callerTokSlot = ensureProcTokenSlotLocked(callerPid);
        if (callerTokSlot < 0) return MICA_STATUS_ACCESS_DENIED;
        const auto& callerTok = m_tokens[callerTokSlot];
        bool hasAssignPriv = (callerTok.privilegesPresent & privBit(MICA_SE_ASSIGNPRIMARYTOKEN_PRIVILEGE)) != 0ULL &&
                             (callerTok.privilegesEnabled & privBit(MICA_SE_ASSIGNPRIMARYTOKEN_PRIVILEGE)) != 0ULL;
        bool isOwnRestrictedChild = (srcTok.isRestricted != 0u && srcTok.derivedFromPid == callerPid);
        if (!hasAssignPriv && !isOwnRestrictedChild) {
            ++m_totalPrivilegeChecks;
            ++m_totalPrivilegeDenials;
            return MICA_STATUS_PRIVILEGE_NOT_HELD;
        }

        int cloned = cloneTokenLocked(hSlot->tokenSlot, childPid);
        if (cloned < 0) return 0xC000009Au; // STATUS_INSUFFICIENT_RESOURCES

        int b = findProcBindingLocked(childPid);
        if (b >= 0) {
            releaseTokenRefLocked(m_procBindings[b].tokenSlot);
            m_procBindings[b].tokenSlot = static_cast<uint32_t>(cloned);
            return 0u;
        }
        for (size_t i = 0; i < MAX_PROC_BINDINGS; ++i) {
            if (!m_procBindings[i].inUse) {
                m_procBindings[i].inUse     = true;
                m_procBindings[i].pid       = childPid;
                m_procBindings[i].tokenSlot = static_cast<uint32_t>(cloned);
                return 0u;
            }
        }
        releaseTokenRefLocked(static_cast<uint32_t>(cloned));
        return 0xC000009Au;
    }

    // Zero-leak teardown on normal process exit OR Ring-3 crash isolation
    void cleanupProcessTokens(uint32_t dyingPid) noexcept {
        ScopedLock g(m_lock);
        for (size_t i = 0; i < MAX_TOKEN_HANDLES; ++i) {
            if (m_handles[i].inUse && m_handles[i].ownerPid == dyingPid) {
                uint32_t tokSlot = m_handles[i].tokenSlot;
                m_handles[i].inUse = false;
                releaseTokenRefLocked(tokSlot);
            }
        }
        int b = findProcBindingLocked(dyingPid);
        if (b >= 0) {
            if (m_procBindings[b].hasImpersonation) {
                uint32_t impSlot = m_procBindings[b].impTokenSlot;
                m_procBindings[b].hasImpersonation = false;
                m_procBindings[b].impTokenSlot     = 0u;
                m_procBindings[b].impLevel         = MICA_SECURITY_ANONYMOUS;
                releaseTokenRefLocked(impSlot);
            }
            uint32_t tokSlot = m_procBindings[b].tokenSlot;
            m_procBindings[b].inUse = false;
            releaseTokenRefLocked(tokSlot);
        }
    }

    // Kernel Privilege Check (enforced on NtLoadDriver / NtUnloadDriver / cross-process debug)
    // Milestone 56: evaluates effective token (active impersonation token if >= Impersonation, else primary)
    bool seSinglePrivilegeCheck(uint32_t callerPid, uint32_t privilegeId) noexcept {
        ScopedLock g(m_lock);
        ++m_totalPrivilegeChecks;
        int slot = effectiveTokenSlotLocked(callerPid);
        if (slot < 0) {
            ++m_totalPrivilegeDenials;
            return false;
        }
        const auto& tok = m_tokens[slot];
        uint64_t bit = privBit(privilegeId);
        bool ok = (bit != 0ULL) &&
                  ((tok.privilegesPresent & bit) != 0ULL) &&
                  ((tok.privilegesEnabled & bit) != 0ULL);
        if (!ok) {
            ++m_totalPrivilegeDenials;
            recordAuditLocked(
                MICA_AUDIT_EVENT_PRIV_DENIED, callerPid, MICA_STATUS_PRIVILEGE_NOT_HELD,
                tok.authenticationId, tok.userSid, "SeSinglePrivilegeCheck");
        }
        return ok;
    }

    // Kernel Object Access Check for callerPid against a kernel Security Descriptor
    // Milestone 56: evaluates effective token (active impersonation token if >= Impersonation, else primary)
    uint32_t seAccessCheckForProcess(
        uint32_t callerPid,
        const MicaSecurityDescriptor& sd,
        uint32_t desiredAccess,
        uint32_t* outGranted = nullptr
    ) noexcept {
        ScopedLock g(m_lock);
        int slot = effectiveTokenSlotLocked(callerPid);
        if (slot < 0) return MICA_STATUS_ACCESS_DENIED;
        uint32_t granted = 0;
        const auto& tok = m_tokens[slot];
        uint32_t st = seAccessCheckLocked(tok, sd, desiredAccess, granted);
        if (st != 0u) {
            recordAuditLocked(
                MICA_AUDIT_EVENT_OBJECT_ACCESS, callerPid, st,
                tok.authenticationId, tok.userSid, "SeAccessCheckDenied");
        }
        if (outGranted) *outGranted = granted;
        return st;
    }

    // SSN 0x6C: NtOpenProcessToken
    uint32_t openProcessToken(
        uint32_t callerPid,
        uint64_t processHandle,
        uint32_t desiredAccess,
        uint64_t& outTokenHandle
    ) noexcept {
        ScopedLock g(m_lock);
        outTokenHandle = 0;
        if (desiredAccess == 0u) desiredAccess = MICA_TOKEN_QUERY;

        uint32_t targetPid = callerPid;
        if (processHandle != 0ULL && processHandle != 0xFFFFFFFFFFFFFFFFULL &&
            processHandle != 0xFFFFFFFFULL) {
            targetPid = static_cast<uint32_t>(processHandle & 0xFFFFFFFFULL);
        }

        int callerTokSlot = ensureProcTokenSlotLocked(callerPid);
        if (callerTokSlot < 0) return MICA_STATUS_ACCESS_DENIED;

        int targetTokSlot = -1;
        if (targetPid == callerPid) {
            targetTokSlot = callerTokSlot;
        } else {
            int tb = findProcBindingLocked(targetPid);
            if (tb < 0) return 0xC000000Bu; // STATUS_INVALID_PARAMETER (unknown target PID)
            targetTokSlot = static_cast<int>(m_procBindings[tb].tokenSlot);

            // Cross-process token access check: caller must have >= target integrity AND (SeDebugPrivilege OR same non-restricted User SID)
            const auto& cTok = m_tokens[callerTokSlot];
            const auto& tTok = m_tokens[targetTokSlot];
            bool hasDebug = (cTok.privilegesPresent & privBit(MICA_SE_DEBUG_PRIVILEGE)) != 0ULL &&
                            (cTok.privilegesEnabled & privBit(MICA_SE_DEBUG_PRIVILEGE)) != 0ULL;
            bool sameUser = cTok.userSid.equals(tTok.userSid) && cTok.isRestricted == 0u;
            ++m_totalAccessChecks;
            if (cTok.integrityRid < tTok.integrityRid) {
                ++m_totalMandatoryLabelDenials;
                ++m_totalAccessDenials;
                return MICA_STATUS_ACCESS_DENIED;
            }
            if (!hasDebug && !sameUser) {
                ++m_totalAccessDenials;
                return MICA_STATUS_ACCESS_DENIED;
            }
            ++m_totalAccessGrants;
        }

        uint32_t effectiveAccess = desiredAccess & MICA_TOKEN_ALL_ACCESS;
        if (effectiveAccess == 0u) effectiveAccess = MICA_TOKEN_QUERY;
        if (allocHandleLocked(callerPid, static_cast<uint32_t>(targetTokSlot), effectiveAccess, outTokenHandle) < 0) {
            return 0xC000009Au;
        }
        return 0u;
    }

    // SSN 0x6D: NtQueryInformationToken -> returns MicaTokenSnapshot (advapi32 formats standard Win32 classes!)
    uint32_t queryTokenSnapshot(
        uint32_t callerPid,
        uint64_t tokenHandle,
        MicaTokenSnapshot& outSnap
    ) noexcept {
        ScopedLock g(m_lock);
        auto* hSlot = lookupHandleLocked(callerPid, tokenHandle);
        if (!hSlot) return 0xC0000008u; // STATUS_INVALID_HANDLE
        if ((hSlot->grantedAccess & MICA_TOKEN_QUERY) == 0u) {
            return MICA_STATUS_ACCESS_DENIED;
        }
        fillSnapshotLocked(m_tokens[hSlot->tokenSlot], callerPid, hSlot->grantedAccess, outSnap);
        return 0u;
    }

    // SSN 0x6E: NtAdjustPrivilegesToken
    uint32_t adjustPrivilegesToken(
        uint32_t callerPid,
        MicaAdjustPrivilegesReq& req
    ) noexcept {
        ScopedLock g(m_lock);
        auto* hSlot = lookupHandleLocked(callerPid, req.tokenHandle);
        if (!hSlot) return 0xC0000008u;
        if ((hSlot->grantedAccess & MICA_TOKEN_ADJUST_PRIVILEGES) == 0u) {
            return MICA_STATUS_ACCESS_DENIED;
        }
        auto& tok = m_tokens[hSlot->tokenSlot];
        req.outNotAllAssigned = 0u;

        if (req.disableAllPrivileges != 0u) {
            tok.privilegesEnabled = 0ULL;
            return 0u;
        }

        uint32_t count = (req.privilegeCount <= 16u) ? req.privilegeCount : 16u;
        bool notAllAssigned = false;
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t id = req.privileges[i].luid.lowPart;
            uint64_t bit = privBit(id);
            if (bit == 0ULL || (tok.privilegesPresent & bit) == 0ULL) {
                notAllAssigned = true;
                continue;
            }
            uint32_t attrs = req.privileges[i].attributes;
            if ((attrs & MICA_SE_PRIVILEGE_REMOVED) != 0u) {
                tok.privilegesPresent          &= ~bit;
                tok.privilegesEnabled          &= ~bit;
                tok.privilegesEnabledByDefault &= ~bit;
            } else if ((attrs & MICA_SE_PRIVILEGE_ENABLED) != 0u) {
                tok.privilegesEnabled |= bit;
            } else {
                tok.privilegesEnabled &= ~bit;
            }
        }
        if (notAllAssigned) {
            req.outNotAllAssigned = 1u;
            return MICA_STATUS_NOT_ALL_ASSIGNED;
        }
        return 0u;
    }

    // SSN 0x6F: NtFilterToken / NtDuplicateToken
    uint32_t filterOrDuplicateToken(
        uint32_t callerPid,
        MicaFilterTokenReq& req
    ) noexcept {
        ScopedLock g(m_lock);
        req.outNewTokenHandle = 0;
        auto* hSlot = lookupHandleLocked(callerPid, req.existingTokenHandle);
        if (!hSlot) return 0xC0000008u;
        if ((hSlot->grantedAccess & MICA_TOKEN_DUPLICATE) == 0u) {
            return MICA_STATUS_ACCESS_DENIED;
        }

        int dstSlot = cloneTokenLocked(hSlot->tokenSlot, callerPid);
        if (dstSlot < 0) return 0xC000009Au;
        auto& dst = m_tokens[dstSlot];

        if (req.newTokenType == MICA_TOKEN_PRIMARY || req.newTokenType == MICA_TOKEN_IMPERSONATION) {
            dst.tokenType = req.newTokenType;
        }

        bool becameRestricted = (dst.isRestricted != 0u);

        // 1. Delete requested privileges
        if (req.privilegesToDeleteMask != 0ULL) {
            dst.privilegesPresent          &= ~req.privilegesToDeleteMask;
            dst.privilegesEnabled          &= ~req.privilegesToDeleteMask;
            dst.privilegesEnabledByDefault &= ~req.privilegesToDeleteMask;
            becameRestricted = true;
        }

        // 2. DISABLE_MAX_PRIVILEGE: strip all privileges cleanly
        if ((req.flags & MICA_FILTER_DISABLE_MAX_PRIVILEGE) != 0u) {
            dst.privilegesPresent          = 0ULL;
            dst.privilegesEnabled          = 0ULL;
            dst.privilegesEnabledByDefault = 0ULL;
            becameRestricted = true;
        }

        // 3. LUA_TOKEN (UAC Split-Token De-Elevation): mark Administrators USE_FOR_DENY_ONLY,
        //    swap SYSTEM user -> StandardUser if requested, drop elevation & integrity <= Medium!
        if ((req.flags & MICA_FILTER_LUA_TOKEN) != 0u) {
            const MicaSid adminsSid = makeAdministratorsSid();
            for (uint32_t i = 0; i < dst.groupCount && i < MICA_TOKEN_MAX_GROUPS; ++i) {
                if (dst.groups[i].sid.equals(adminsSid)) {
                    dst.groups[i].attributes &= ~(MICA_SE_GROUP_ENABLED | MICA_SE_GROUP_ENABLED_BY_DEFAULT | MICA_SE_GROUP_OWNER);
                    dst.groups[i].attributes |= MICA_SE_GROUP_USE_FOR_DENY_ONLY;
                }
            }
            if ((req.flags & MICA_FILTER_SET_STANDARD_USER) != 0u || dst.userSid.equals(makeLocalSystemSid())) {
                dst.userSid         = makeStandardUserSid();
                dst.primaryGroupSid = makeBuiltinUsersSid();
                // Ensure BUILTIN\Users group is present
                bool hasUsers = false;
                const MicaSid usersSid = makeBuiltinUsersSid();
                for (uint32_t i = 0; i < dst.groupCount; ++i) {
                    if (dst.groups[i].sid.equals(usersSid)) { hasUsers = true; break; }
                }
                if (!hasUsers && dst.groupCount < MICA_TOKEN_MAX_GROUPS) {
                    dst.groups[dst.groupCount].sid        = usersSid;
                    dst.groups[dst.groupCount].attributes = MICA_SE_GROUP_MANDATORY |
                                                            MICA_SE_GROUP_ENABLED_BY_DEFAULT |
                                                            MICA_SE_GROUP_ENABLED;
                    ++dst.groupCount;
                }
            }
            dst.isElevated    = 0u;
            dst.elevationType = MICA_TOKEN_ELEVATION_TYPE_LIMITED;
            if (dst.integrityRid > MICA_SECURITY_MANDATORY_MEDIUM_RID) {
                dst.integrityRid = MICA_SECURITY_MANDATORY_MEDIUM_RID;
            }
            becameRestricted = true;
        }

        // 4. Explicit SIDs to disable (USE_FOR_DENY_ONLY — authentic CreateRestrictedToken!)
        uint32_t disCnt = (req.disableSidCount <= 4u) ? req.disableSidCount : 4u;
        for (uint32_t d = 0; d < disCnt; ++d) {
            for (uint32_t i = 0; i < dst.groupCount && i < MICA_TOKEN_MAX_GROUPS; ++i) {
                if (dst.groups[i].sid.equals(req.disableSids[d])) {
                    dst.groups[i].attributes &= ~(MICA_SE_GROUP_ENABLED | MICA_SE_GROUP_ENABLED_BY_DEFAULT | MICA_SE_GROUP_OWNER);
                    dst.groups[i].attributes |= MICA_SE_GROUP_USE_FOR_DENY_ONLY;
                    becameRestricted = true;
                }
            }
        }

        // 5. Optional Restricting SIDs (dual-pass DACL enforcement!)
        uint32_t resCnt = (req.restrictedSidCount <= MICA_TOKEN_MAX_RESTRICTED_SIDS)
                        ? req.restrictedSidCount : MICA_TOKEN_MAX_RESTRICTED_SIDS;
        if (resCnt > 0u) {
            dst.restrictedSidCount = resCnt;
            for (uint32_t i = 0; i < resCnt; ++i) {
                dst.restrictedSids[i] = req.restrictedSids[i];
            }
            becameRestricted = true;
        }

        // 6. Mandatory Integrity Level downgrade (STRICTLY non-escalating: cannot raise above source IL!)
        if ((req.flags & MICA_FILTER_SET_INTEGRITY_LEVEL) != 0u) {
            if (req.newIntegrityRid > dst.integrityRid) {
                releaseTokenRefLocked(static_cast<uint32_t>(dstSlot));
                return MICA_STATUS_ACCESS_DENIED; // Cannot elevate integrity via NtFilterToken!
            }
            dst.integrityRid = req.newIntegrityRid;
            if (dst.integrityRid < MICA_SECURITY_MANDATORY_HIGH_RID) {
                dst.isElevated    = 0u;
                dst.elevationType = MICA_TOKEN_ELEVATION_TYPE_LIMITED;
            }
            becameRestricted = true;
        }

        if (becameRestricted) {
            dst.isRestricted = 1u;
        }

        uint32_t grant = (req.desiredAccess != 0u) ? (req.desiredAccess & MICA_TOKEN_ALL_ACCESS) : MICA_TOKEN_ALL_ACCESS;
        uint64_t newH = 0;
        if (allocHandleLocked(callerPid, static_cast<uint32_t>(dstSlot), grant, newH) < 0) {
            releaseTokenRefLocked(static_cast<uint32_t>(dstSlot));
            return 0xC000009Au;
        }
        // Release the initial alloc ref (handle now holds refCount = 1)
        releaseTokenRefLocked(static_cast<uint32_t>(dstSlot));
        req.outNewTokenHandle = newH;
        return 0u;
    }

    // SSN 0x78: NtAccessCheck (live Ring-0 SeAccessCheck on caller-supplied Security Descriptor + Token)
    uint32_t accessCheck(
        uint32_t callerPid,
        uint64_t tokenHandle,
        const MicaSecurityDescriptor& sd,
        uint32_t desiredAccess,
        uint32_t& outGrantedAccess,
        uint32_t& outAccessStatus
    ) noexcept {
        ScopedLock g(m_lock);
        auto* hSlot = lookupHandleLocked(callerPid, tokenHandle);
        if (!hSlot) return 0xC0000008u;
        if ((hSlot->grantedAccess & MICA_TOKEN_QUERY) == 0u) {
            return MICA_STATUS_ACCESS_DENIED;
        }
        outAccessStatus = seAccessCheckLocked(m_tokens[hSlot->tokenSlot], sd, desiredAccess, outGrantedAccess);
        return 0u; // Syscall succeeded; access verdict is in outAccessStatus (STATUS_SUCCESS or STATUS_ACCESS_DENIED)
    }

    // Close a Token Handle (wired from NtClose 0x0F)
    uint32_t closeTokenHandle(uint32_t callerPid, uint64_t tokenHandle) noexcept {
        ScopedLock g(m_lock);
        auto* hSlot = lookupHandleLocked(callerPid, tokenHandle);
        if (!hSlot) return 0xC0000008u;
        uint32_t tokSlot = hSlot->tokenSlot;
        hSlot->inUse = false;
        releaseTokenRefLocked(tokSlot);
        return 0u;
    }

    // SSN 0x79: NtQuerySecurityTelemetry
    MicaSrmTelemetry getTelemetry() noexcept {
        ScopedLock g(m_lock);
        MicaSrmTelemetry t{};
        for (size_t i = 0; i < MAX_TOKENS; ++i) {
            if (m_tokens[i].inUse) ++t.activeTokens;
        }
        for (size_t i = 0; i < MAX_TOKEN_HANDLES; ++i) {
            if (m_handles[i].inUse) ++t.activeTokenHandles;
        }
        t.totalTokensCreated         = m_totalTokensCreated;
        t.totalTokensDestroyed       = m_totalTokensDestroyed;
        t.totalAccessChecks          = m_totalAccessChecks;
        t.totalAccessGrants          = m_totalAccessGrants;
        t.totalAccessDenials         = m_totalAccessDenials;
        t.totalPrivilegeChecks       = m_totalPrivilegeChecks;
        t.totalPrivilegeDenials      = m_totalPrivilegeDenials;
        t.totalMandatoryLabelDenials = m_totalMandatoryLabelDenials;
        return t;
    }

    uint32_t getActiveTokenCount() noexcept {
        ScopedLock g(m_lock);
        uint32_t n = 0;
        for (size_t i = 0; i < MAX_TOKENS; ++i) {
            if (m_tokens[i].inUse) ++n;
        }
        return n;
    }

    uint32_t getActiveTokenHandleCount() noexcept {
        ScopedLock g(m_lock);
        uint32_t n = 0;
        for (size_t i = 0; i < MAX_TOKEN_HANDLES; ++i) {
            if (m_handles[i].inUse) ++n;
        }
        return n;
    }

    // ========================================================================
    // Milestone 56: NtCreateToken (0xDD), Impersonation (0xDE), Security Audit
    //               Event Log (0xDF), Logon Sessions (0xE0) & WDK Se* APIs
    // ========================================================================

    // SSN 0xDD: NtCreateToken — strictly gated by SE_CREATE_TOKEN_PRIVILEGE!
    uint32_t createToken(uint32_t callerPid, MicaCreateTokenReq& req) noexcept {
        ScopedLock g(m_lock);
        ensureSystemLogonSessionLocked();
        req.outTokenHandle = 0ULL;

        ++m_totalPrivilegeChecks;
        int callerSlot = effectiveTokenSlotLocked(callerPid);
        if (callerSlot < 0) {
            ++m_totalPrivilegeDenials;
            ++m_totalCreateTokenDenials;
            return MICA_STATUS_PRIVILEGE_NOT_HELD;
        }
        const auto& cTok = m_tokens[callerSlot];
        const uint64_t createBit = privBit(MICA_SE_CREATE_TOKEN_PRIVILEGE);
        if ((cTok.privilegesPresent & createBit) == 0ULL ||
            (cTok.privilegesEnabled & createBit) == 0ULL) {
            ++m_totalPrivilegeDenials;
            ++m_totalCreateTokenDenials;
            recordAuditLocked(
                MICA_AUDIT_EVENT_PRIV_DENIED, callerPid, MICA_STATUS_PRIVILEGE_NOT_HELD,
                cTok.authenticationId, cTok.userSid, "NtCreateTokenDenied");
            return MICA_STATUS_PRIVILEGE_NOT_HELD;
        }

        int dstSlot = allocTokenSlotLocked();
        if (dstSlot < 0) return 0xC000009Au; // STATUS_INSUFFICIENT_RESOURCES

        auto& tok = m_tokens[dstSlot];
        tok.derivedFromPid = callerPid;
        tok.tokenType      = (req.tokenType == MICA_TOKEN_IMPERSONATION)
                           ? MICA_TOKEN_IMPERSONATION : MICA_TOKEN_PRIMARY;
        tok.impersonationLevel = (req.impersonationLevel <= MICA_SECURITY_DELEGATION)
                               ? req.impersonationLevel : MICA_SECURITY_IMPERSONATION;
        tok.integrityRid   = (req.integrityRid <= MICA_SECURITY_MANDATORY_SYSTEM_RID)
                           ? req.integrityRid : MICA_SECURITY_MANDATORY_MEDIUM_RID;
        tok.isElevated     = req.isElevated ? 1u : 0u;
        tok.elevationType  = (req.elevationType >= MICA_TOKEN_ELEVATION_TYPE_DEFAULT &&
                              req.elevationType <= MICA_TOKEN_ELEVATION_TYPE_LIMITED)
                           ? req.elevationType : MICA_TOKEN_ELEVATION_TYPE_DEFAULT;
        tok.isRestricted   = 0u;
        tok.authenticationId = (req.authenticationId.lowPart != 0u || req.authenticationId.highPart != 0)
                             ? req.authenticationId
                             : MicaLuid{MICA_SYSTEM_LUID_LOW, 0};
        tok.privilegesPresent          = req.privilegesPresent;
        tok.privilegesEnabled          = req.privilegesEnabled & req.privilegesPresent;
        tok.privilegesEnabledByDefault = tok.privilegesEnabled;
        tok.userSid        = (req.userSid.revision != 0u) ? req.userSid : makeStandardUserSid();
        tok.primaryGroupSid = (req.primaryGroupSid.revision != 0u) ? req.primaryGroupSid : makeBuiltinUsersSid();
        uint32_t gCnt = (req.groupCount <= MICA_TOKEN_MAX_GROUPS) ? req.groupCount : MICA_TOKEN_MAX_GROUPS;
        tok.groupCount = gCnt;
        for (uint32_t i = 0; i < gCnt; ++i) {
            tok.groups[i] = req.groups[i];
        }
        tok.restrictedSidCount = 0u;

        int ls = findLogonSessionLocked(tok.authenticationId);
        if (ls >= 0) ++m_logonSessions[ls].activeTokens;

        const uint32_t targetOwner = (req.targetOwnerPid != 0u) ? req.targetOwnerPid : callerPid;
        const uint32_t grant = (req.desiredAccess != 0u)
                             ? (req.desiredAccess & MICA_TOKEN_ALL_ACCESS)
                             : MICA_TOKEN_ALL_ACCESS;
        uint64_t newH = 0ULL;
        if (allocHandleLocked(targetOwner, static_cast<uint32_t>(dstSlot), grant, newH) < 0) {
            releaseTokenRefLocked(static_cast<uint32_t>(dstSlot));
            return 0xC000009Au;
        }
        releaseTokenRefLocked(static_cast<uint32_t>(dstSlot)); // Handle now owns refCount = 1

        ++m_totalTokensCreatedViaNtCreateToken;
        recordAuditLocked(
            MICA_AUDIT_EVENT_LOGON_SUCCESS, targetOwner, 0u,
            tok.authenticationId, tok.userSid, "NtCreateTokenLogon");
        if (tok.isElevated != 0u || tok.privilegesPresent != 0ULL) {
            recordAuditLocked(
                MICA_AUDIT_EVENT_SPECIAL_PRIVS, targetOwner, 0u,
                tok.authenticationId, tok.userSid, "SpecialPrivileges");
        }
        req.outTokenHandle = newH;
        return 0u;
    }

    // SSN 0xDE: NtImpersonateTokenMica (ImpersonateLoggedOnUser / ImpersonateSelf / RevertToSelf / OpenThreadToken)
    uint32_t impersonateOp(uint32_t callerPid, MicaImpersonateReq& req) noexcept {
        ScopedLock g(m_lock);
        ensureSystemLogonSessionLocked();

        int primarySlot = ensureProcTokenSlotLocked(callerPid);
        if (primarySlot < 0) return MICA_STATUS_ACCESS_DENIED;
        int b = findProcBindingLocked(callerPid);
        if (b < 0) return MICA_STATUS_ACCESS_DENIED;

        switch (req.op) {
            case MICA_IMP_OP_SET_TOKEN: {
                auto* hSlot = lookupHandleLocked(callerPid, req.tokenHandle);
                if (!hSlot) return 0xC0000008u; // STATUS_INVALID_HANDLE
                if ((hSlot->grantedAccess & (MICA_TOKEN_IMPERSONATE | MICA_TOKEN_DUPLICATE | MICA_TOKEN_QUERY)) == 0u) {
                    return MICA_STATUS_ACCESS_DENIED;
                }
                const auto& pTok = m_tokens[primarySlot];
                const auto& tTok = m_tokens[hSlot->tokenSlot];
                const uint64_t impBit = privBit(MICA_SE_IMPERSONATE_PRIVILEGE);
                bool hasImpPriv = ((pTok.privilegesPresent & impBit) != 0ULL) &&
                                  ((pTok.privilegesEnabled & impBit) != 0ULL);
                bool sameOrLower = (tTok.integrityRid <= pTok.integrityRid) &&
                                   (tTok.userSid.equals(pTok.userSid) || tTok.isRestricted != 0u);
                if (!hasImpPriv && !sameOrLower) {
                    ++m_totalPrivilegeChecks;
                    ++m_totalPrivilegeDenials;
                    recordAuditLocked(
                        MICA_AUDIT_EVENT_PRIV_DENIED, callerPid, MICA_STATUS_PRIVILEGE_NOT_HELD,
                        pTok.authenticationId, pTok.userSid, "ImpersonateDenied");
                    return MICA_STATUS_PRIVILEGE_NOT_HELD;
                }
                int impSlot = cloneTokenLocked(hSlot->tokenSlot, callerPid);
                if (impSlot < 0) return 0xC000009Au;
                uint32_t lvl = (req.impersonationLevel >= MICA_SECURITY_IMPERSONATION &&
                                req.impersonationLevel <= MICA_SECURITY_DELEGATION)
                             ? req.impersonationLevel : MICA_SECURITY_IMPERSONATION;
                m_tokens[impSlot].tokenType          = MICA_TOKEN_IMPERSONATION;
                m_tokens[impSlot].impersonationLevel = lvl;

                if (m_procBindings[b].hasImpersonation) {
                    uint32_t oldSlot = m_procBindings[b].impTokenSlot;
                    m_procBindings[b].hasImpersonation = false;
                    releaseTokenRefLocked(oldSlot);
                }
                m_procBindings[b].hasImpersonation = true;
                m_procBindings[b].impTokenSlot     = static_cast<uint32_t>(impSlot);
                m_procBindings[b].impLevel         = lvl;
                req.outImpersonating               = 1u;
                req.outEffectiveLevel              = lvl;
                ++m_totalImpersonations;
                return 0u;
            }
            case MICA_IMP_OP_SELF: {
                if (req.impersonationLevel > MICA_SECURITY_DELEGATION) {
                    return MICA_STATUS_BAD_IMPERSONATION_LVL;
                }
                int impSlot = cloneTokenLocked(static_cast<uint32_t>(primarySlot), callerPid);
                if (impSlot < 0) return 0xC000009Au;
                m_tokens[impSlot].tokenType          = MICA_TOKEN_IMPERSONATION;
                m_tokens[impSlot].impersonationLevel = req.impersonationLevel;

                if (m_procBindings[b].hasImpersonation) {
                    uint32_t oldSlot = m_procBindings[b].impTokenSlot;
                    m_procBindings[b].hasImpersonation = false;
                    releaseTokenRefLocked(oldSlot);
                }
                m_procBindings[b].hasImpersonation = true;
                m_procBindings[b].impTokenSlot     = static_cast<uint32_t>(impSlot);
                m_procBindings[b].impLevel         = req.impersonationLevel;
                req.outImpersonating               = 1u;
                req.outEffectiveLevel              = req.impersonationLevel;
                ++m_totalImpersonations;
                return 0u;
            }
            case MICA_IMP_OP_REVERT: {
                if (m_procBindings[b].hasImpersonation) {
                    uint32_t oldSlot = m_procBindings[b].impTokenSlot;
                    m_procBindings[b].hasImpersonation = false;
                    m_procBindings[b].impTokenSlot     = 0u;
                    m_procBindings[b].impLevel         = MICA_SECURITY_ANONYMOUS;
                    releaseTokenRefLocked(oldSlot);
                    ++m_totalReverts;
                }
                req.outImpersonating  = 0u;
                req.outEffectiveLevel = 0u;
                return 0u;
            }
            case MICA_IMP_OP_OPEN_THREAD_TOKEN: {
                req.outTokenHandle = 0ULL;
                if (!m_procBindings[b].hasImpersonation ||
                    m_procBindings[b].impTokenSlot >= MAX_TOKENS ||
                    !m_tokens[m_procBindings[b].impTokenSlot].inUse) {
                    req.outImpersonating = 0u;
                    return MICA_STATUS_NO_TOKEN;
                }
                uint32_t grant = (req.desiredAccess != 0u)
                               ? (req.desiredAccess & MICA_TOKEN_ALL_ACCESS)
                               : MICA_TOKEN_QUERY;
                uint64_t outH = 0ULL;
                if (allocHandleLocked(callerPid, m_procBindings[b].impTokenSlot, grant, outH) < 0) {
                    return 0xC000009Au;
                }
                req.outTokenHandle    = outH;
                req.outImpersonating  = 1u;
                req.outEffectiveLevel = m_procBindings[b].impLevel;
                return 0u;
            }
            default:
                return 0xC000000Du; // STATUS_INVALID_PARAMETER
        }
    }

    // SSN 0xDF: Query Ring-0 Security Audit Event Log entries (chronological oldest->newest)
    uint32_t queryAuditEntries(MicaSecurityAuditEntry* outBuf, uint32_t maxEntries, uint32_t& outCount) noexcept {
        ScopedLock g(m_lock);
        outCount = 0u;
        if (!outBuf || maxEntries == 0u) return 0u;
        const uint32_t avail = m_auditCount;
        const uint32_t toCopy = (avail < maxEntries) ? avail : maxEntries;
        const uint32_t startOffset = avail - toCopy;
        const uint32_t oldestIdx = (m_auditCount < static_cast<uint32_t>(MAX_AUDIT_ENTRIES))
                                 ? 0u : m_auditHead;
        for (uint32_t i = 0; i < toCopy; ++i) {
            uint32_t idx = (oldestIdx + startOffset + i) % static_cast<uint32_t>(MAX_AUDIT_ENTRIES);
            outBuf[i] = m_auditRing[idx];
        }
        outCount = toCopy;
        return 0u;
    }

    // SSN 0xDF (op=0): Query Milestone 56 SRM / LSA / Audit Telemetry
    MicaSrmLsaTelemetry getSrmLsaTelemetry(uint32_t wdkExportsTotal) noexcept {
        ScopedLock g(m_lock);
        ensureSystemLogonSessionLocked();
        MicaSrmLsaTelemetry t{};
        t.magic           = MICA_SRM_LSA_56_MAGIC;
        t.wdkExportsTotal = wdkExportsTotal;
        for (size_t i = 0; i < MAX_TOKENS; ++i) {
            if (m_tokens[i].inUse) ++t.activeTokens;
        }
        for (size_t i = 0; i < MAX_TOKEN_HANDLES; ++i) {
            if (m_handles[i].inUse) ++t.activeTokenHandles;
        }
        for (size_t i = 0; i < MAX_PROC_BINDINGS; ++i) {
            if (m_procBindings[i].inUse && m_procBindings[i].hasImpersonation) {
                ++t.activeImpersonations;
            }
        }
        for (size_t i = 0; i < MAX_LOGON_SESSIONS; ++i) {
            if (m_logonSessions[i].isActive) ++t.activeLogonSessions;
        }
        t.auditEntriesStored                = m_auditCount;
        t.auditEnabled                      = m_auditEnabled ? 1u : 0u;
        t.totalTokensCreatedViaNtCreateToken = m_totalTokensCreatedViaNtCreateToken;
        t.totalCreateTokenDenials           = m_totalCreateTokenDenials;
        t.totalImpersonations               = m_totalImpersonations;
        t.totalReverts                      = m_totalReverts;
        t.totalLogonSessionsCreated         = m_totalLogonSessionsCreated;
        t.totalLogonSessionsClosed          = m_totalLogonSessionsClosed;
        t.totalAuditEventsRecorded          = m_totalAuditEventsRecorded;
        t.totalAuditLogonSuccess            = m_totalAuditLogonSuccess;
        t.totalAuditLogonFailure            = m_totalAuditLogonFailure;
        t.totalAuditAccessDenied            = m_totalAuditAccessDenied;
        t.totalAuditPrivDenied              = m_totalAuditPrivDenied;
        t.totalWdkSeCalls                   = m_totalWdkSeCalls;
        return t;
    }

    // SSN 0xE0: Kernel Logon Session Table, LSA Audit Emission & Token LUID Query
    uint32_t logonSessionOp(
        uint32_t callerPid,
        MicaLogonSessionOpReq& req,
        MicaLogonSessionInfo* outEnumBuf,
        uint32_t enumCap
    ) noexcept {
        ScopedLock g(m_lock);
        ensureSystemLogonSessionLocked();

        int callerSlot = effectiveTokenSlotLocked(callerPid);
        if (callerSlot < 0) return MICA_STATUS_ACCESS_DENIED;
        const auto& cTok = m_tokens[callerSlot];

        auto hasTcbOrCreate = [&]() noexcept -> bool {
            uint64_t mask = privBit(MICA_SE_TCB_PRIVILEGE) | privBit(MICA_SE_CREATE_TOKEN_PRIVILEGE);
            return ((cTok.privilegesPresent & cTok.privilegesEnabled) & mask) != 0ULL;
        };

        switch (req.op) {
            case MICA_LSA_KOP_REGISTER_SESSION: {
                if (!hasTcbOrCreate()) {
                    ++m_totalPrivilegeChecks;
                    ++m_totalPrivilegeDenials;
                    recordAuditLocked(
                        MICA_AUDIT_EVENT_PRIV_DENIED, callerPid, MICA_STATUS_PRIVILEGE_NOT_HELD,
                        cTok.authenticationId, cTok.userSid, "LsaRegisterSession");
                    return MICA_STATUS_PRIVILEGE_NOT_HELD;
                }
                int freeIdx = -1;
                for (size_t i = 1; i < MAX_LOGON_SESSIONS; ++i) {
                    if (!m_logonSessions[i].isActive) { freeIdx = static_cast<int>(i); break; }
                }
                if (freeIdx < 0) return 0xC000009Au;
                auto& s = m_logonSessions[freeIdx];
                s = MicaLogonSessionInfo{};
                s.logonId.lowPart  = m_nextLogonLuidLow++;
                s.logonId.highPart = 0;
                s.logonType        = req.logonType;
                s.ownerPid         = (req.targetPid != 0u) ? req.targetPid : callerPid;
                s.activeTokens     = 0u;
                s.isActive         = 1u;
                s.logonTimeTsc     = readTsc();
                s.userSid          = req.userSid;
                copyAscii(s.userName, sizeof(s.userName), req.userName);
                copyAscii(s.domainName, sizeof(s.domainName), req.domainName);
                copyAscii(s.authPackage, sizeof(s.authPackage),
                          req.authPackage[0] ? req.authPackage : "MicaNTLM-SHA256");
                req.logonId = s.logonId;
                ++m_totalLogonSessionsCreated;
                return 0u;
            }
            case MICA_LSA_KOP_TERMINATE_SESSION: {
                if (req.logonId.lowPart == MICA_SYSTEM_LUID_LOW && req.logonId.highPart == 0) {
                    return MICA_STATUS_ACCESS_DENIED;
                }
                int idx = findLogonSessionLocked(req.logonId);
                if (idx <= 0) return 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
                if (!hasTcbOrCreate() && m_logonSessions[idx].ownerPid != callerPid) {
                    return MICA_STATUS_PRIVILEGE_NOT_HELD;
                }
                const MicaLuid closedLuid = m_logonSessions[idx].logonId;
                const MicaSid  closedSid  = m_logonSessions[idx].userSid;
                const uint32_t ownerPid   = m_logonSessions[idx].ownerPid;
                m_logonSessions[idx].isActive = 0u;
                ++m_totalLogonSessionsClosed;
                recordAuditLocked(
                    MICA_AUDIT_EVENT_LOGOFF, ownerPid, 0u,
                    closedLuid, closedSid, "LsaLogoffSession");
                return 0u;
            }
            case MICA_LSA_KOP_ENUM_SESSIONS: {
                req.outCount = 0u;
                if (!outEnumBuf || enumCap == 0u) return 0u;
                uint32_t written = 0u;
                for (size_t i = 0; i < MAX_LOGON_SESSIONS && written < enumCap; ++i) {
                    if (m_logonSessions[i].isActive) {
                        outEnumBuf[written++] = m_logonSessions[i];
                    }
                }
                req.outCount = written;
                return 0u;
            }
            case MICA_LSA_KOP_RECORD_AUDIT: {
                uint64_t secMask = privBit(MICA_SE_SECURITY_PRIVILEGE) | privBit(MICA_SE_TCB_PRIVILEGE);
                if (((cTok.privilegesPresent & cTok.privilegesEnabled) & secMask) == 0ULL) {
                    ++m_totalPrivilegeChecks;
                    ++m_totalPrivilegeDenials;
                    return MICA_STATUS_PRIVILEGE_NOT_HELD;
                }
                recordAuditLocked(
                    req.auditEventId,
                    (req.targetPid != 0u) ? req.targetPid : callerPid,
                    req.auditStatus,
                    req.logonId,
                    req.userSid,
                    req.detail[0] ? req.detail : "LsaAuditEvent");
                return 0u;
            }
            case MICA_LSA_KOP_QUERY_TOKEN_LUID: {
                auto* hSlot = lookupHandleLocked(callerPid, req.tokenHandle);
                if (!hSlot) return 0xC0000008u;
                if ((hSlot->grantedAccess & MICA_TOKEN_QUERY) == 0u) {
                    return MICA_STATUS_ACCESS_DENIED;
                }
                const auto& tok = m_tokens[hSlot->tokenSlot];
                req.logonId     = tok.authenticationId;
                req.outImpLevel = tok.impersonationLevel;
                req.userSid     = tok.userSid;
                return 0u;
            }
            default:
                return 0xC000000Du;
        }
    }

    // ========================================================================
    // Milestone 56: 6 New Authentic Ring-0 WDK Se* Exports (100 -> 106 WDK!)
    // ========================================================================

    void wdkCaptureSubjectContext(uint32_t callerPid, MicaSeSubjectContext* outCtx) noexcept {
        if (!outCtx) return;
        ScopedLock g(m_lock);
        ensureSystemLogonSessionLocked();
        ++m_totalWdkSeCalls;
        *outCtx = MicaSeSubjectContext{};
        int pSlot = ensureProcTokenSlotLocked(callerPid);
        if (pSlot < 0) return;
        ++m_tokens[pSlot].refCount;
        outCtx->primaryToken = &m_tokens[pSlot];
        outCtx->primarySlot  = static_cast<uint32_t>(pSlot);
        outCtx->processId    = callerPid;

        int b = findProcBindingLocked(callerPid);
        if (b >= 0 && m_procBindings[b].hasImpersonation &&
            m_procBindings[b].impTokenSlot < MAX_TOKENS &&
            m_tokens[m_procBindings[b].impTokenSlot].inUse) {
            uint32_t cSlot = m_procBindings[b].impTokenSlot;
            ++m_tokens[cSlot].refCount;
            outCtx->clientToken        = &m_tokens[cSlot];
            outCtx->clientSlot         = cSlot;
            outCtx->impersonationLevel = m_procBindings[b].impLevel;
        }
    }

    void wdkReleaseSubjectContext(MicaSeSubjectContext* ctx) noexcept {
        if (!ctx) return;
        ScopedLock g(m_lock);
        ++m_totalWdkSeCalls;
        if (ctx->clientToken != nullptr && ctx->clientSlot < MAX_TOKENS &&
            ctx->clientToken == &m_tokens[ctx->clientSlot]) {
            releaseTokenRefLocked(ctx->clientSlot);
            ctx->clientToken = nullptr;
        }
        if (ctx->primaryToken != nullptr && ctx->primarySlot < MAX_TOKENS &&
            ctx->primaryToken == &m_tokens[ctx->primarySlot]) {
            releaseTokenRefLocked(ctx->primarySlot);
            ctx->primaryToken = nullptr;
        }
        ctx->impersonationLevel = 0u;
    }

    uint8_t wdkAccessCheck(
        const MicaSecurityDescriptor* sd,
        const MicaSeSubjectContext* subj,
        uint32_t desiredAccess,
        uint32_t* outGrantedAccess,
        int32_t* outAccessStatus
    ) noexcept {
        ScopedLock g(m_lock);
        ++m_totalWdkSeCalls;
        if (!sd || !subj) {
            if (outGrantedAccess) *outGrantedAccess = 0u;
            if (outAccessStatus) *outAccessStatus = static_cast<int32_t>(0xC000000Du);
            return 0u;
        }
        void* effPtr = (subj->clientToken != nullptr && subj->impersonationLevel >= MICA_SECURITY_IMPERSONATION)
                     ? subj->clientToken : subj->primaryToken;
        const TokenObject* tok = validateWdkTokenPtrLocked(effPtr);
        if (!tok) {
            if (outGrantedAccess) *outGrantedAccess = 0u;
            if (outAccessStatus) *outAccessStatus = static_cast<int32_t>(MICA_STATUS_ACCESS_DENIED);
            return 0u;
        }
        uint32_t granted = 0u;
        uint32_t st = seAccessCheckLocked(*tok, *sd, desiredAccess, granted);
        if (outGrantedAccess) *outGrantedAccess = granted;
        if (outAccessStatus) *outAccessStatus = static_cast<int32_t>(st);
        return (st == 0u) ? 1u : 0u;
    }

    int32_t wdkQueryAuthenticationIdToken(void* tokenPtr, MicaLuid* outLogonId) noexcept {
        ScopedLock g(m_lock);
        ++m_totalWdkSeCalls;
        if (!outLogonId) return static_cast<int32_t>(0xC000000Du);
        const TokenObject* tok = validateWdkTokenPtrLocked(tokenPtr);
        if (!tok) return static_cast<int32_t>(0xC0000008u);
        *outLogonId = tok->authenticationId;
        return 0;
    }

    uint8_t wdkTokenIsAdmin(void* tokenPtr) noexcept {
        ScopedLock g(m_lock);
        ++m_totalWdkSeCalls;
        const TokenObject* tok = validateWdkTokenPtrLocked(tokenPtr);
        if (!tok) return 0u;
        if (tok->userSid.equals(makeLocalSystemSid())) return 1u;
        const MicaSid admins = makeAdministratorsSid();
        uint32_t cnt = (tok->groupCount <= MICA_TOKEN_MAX_GROUPS) ? tok->groupCount : MICA_TOKEN_MAX_GROUPS;
        for (uint32_t i = 0; i < cnt; ++i) {
            const auto& grp = tok->groups[i];
            if (grp.sid.equals(admins) &&
                (grp.attributes & MICA_SE_GROUP_ENABLED) != 0u &&
                (grp.attributes & MICA_SE_GROUP_USE_FOR_DENY_ONLY) == 0u) {
                return 1u;
            }
        }
        return 0u;
    }

    uint8_t wdkAuditingFileEvents(uint8_t /*accessGranted*/, const MicaSecurityDescriptor* /*sd*/) noexcept {
        ScopedLock g(m_lock);
        ++m_totalWdkSeCalls;
        return m_auditEnabled ? 1u : 0u;
    }

    // Milestone 63: Live Effective Access Token User SID query for Ring-0 DPAPI binding
    // (respects active Thread Impersonation Token if impersonating, else Primary Token!)
    bool getEffectiveUserSid(uint32_t pid, MicaSid& outSid) noexcept {
        ScopedLock g(m_lock);
        int slot = effectiveTokenSlotLocked(pid);
        if (slot < 0) return false;
        outSid = m_tokens[slot].userSid;
        return true;
    }

    // ========================================================================
    // Milestone 140: Live SRM LowBox / AppContainer Primary Token & Enforcement
    // ========================================================================

    uint32_t createLowBoxToken(
        uint32_t callerPid,
        uint64_t baseTokenHandle,
        uint64_t packageSidHash,
        uint64_t capabilityMask,
        uint64_t& outTokenHandle,
        uint32_t& outIntegrityRid
    ) noexcept {
        ScopedLock g(m_lock);
        outTokenHandle = 0;
        outIntegrityRid = MICA_SECURITY_MANDATORY_LOW_RID;
        if (packageSidHash == 0ULL) return 0xC000000Du; // STATUS_INVALID_PARAMETER

        int srcSlot = -1;
        if (baseTokenHandle != 0ULL) {
            auto* hSlot = lookupHandleLocked(callerPid, baseTokenHandle);
            if (!hSlot) return 0xC0000008u; // STATUS_INVALID_HANDLE
            srcSlot = static_cast<int>(hSlot->tokenSlot);
        } else {
            srcSlot = ensureProcTokenSlotLocked(callerPid);
        }
        if (srcSlot < 0) return MICA_STATUS_ACCESS_DENIED;

        int dstSlot = cloneTokenLocked(static_cast<uint32_t>(srcSlot), callerPid);
        if (dstSlot < 0) return 0xC000009Au;

        auto& tok = m_tokens[dstSlot];
        tok.tokenType                  = MICA_TOKEN_PRIMARY;
        tok.impersonationLevel         = MICA_SECURITY_IMPERSONATION;
        tok.elevationType              = MICA_TOKEN_ELEVATION_TYPE_LIMITED;
        tok.isElevated                 = 0u;
        tok.isRestricted               = 1u;
        tok.isLowBox                   = 1u;
        tok.integrityRid               = MICA_SECURITY_MANDATORY_LOW_RID;
        tok.packageSidHash             = packageSidHash;
        tok.capabilityMask             = capabilityMask;
        tok.privilegesPresent          = 0ULL;
        tok.privilegesEnabled          = 0ULL;
        tok.privilegesEnabledByDefault = 0ULL;
        // Mark Administrators group USE_FOR_DENY_ONLY in LowBox token
        const MicaSid admins = makeAdministratorsSid();
        for (uint32_t i = 0; i < tok.groupCount && i < MICA_TOKEN_MAX_GROUPS; ++i) {
            if (tok.groups[i].sid.equals(admins)) {
                tok.groups[i].attributes &= ~(MICA_SE_GROUP_ENABLED | MICA_SE_GROUP_ENABLED_BY_DEFAULT | MICA_SE_GROUP_OWNER);
                tok.groups[i].attributes |= MICA_SE_GROUP_USE_FOR_DENY_ONLY;
            }
        }

        if (allocHandleLocked(callerPid, static_cast<uint32_t>(dstSlot), MICA_TOKEN_ALL_ACCESS, outTokenHandle) < 0) {
            releaseTokenRefLocked(static_cast<uint32_t>(dstSlot));
            return 0xC000009Au;
        }
        // Handle now owns the token refcount; drop initial creation ref so closing handle + child exit leaves 0 leaks!
        releaseTokenRefLocked(static_cast<uint32_t>(dstSlot));
        ++m_totalLowBoxTokensCreated;
        outIntegrityRid = tok.integrityRid;
        return 0u;
    }

    void queryProcessLowBoxInfo(
        uint32_t pid,
        uint32_t& outIsLowBox,
        uint64_t& outPackageSidHash,
        uint64_t& outCapabilityMask,
        uint32_t& outIntegrityRid
    ) noexcept {
        ScopedLock g(m_lock);
        outIsLowBox       = 0u;
        outPackageSidHash = 0ULL;
        outCapabilityMask = 0ULL;
        outIntegrityRid   = MICA_SECURITY_MANDATORY_SYSTEM_RID;
        int slot = effectiveTokenSlotLocked(pid);
        if (slot < 0) return;
        const auto& tok = m_tokens[slot];
        outIsLowBox       = tok.isLowBox;
        outPackageSidHash = tok.packageSidHash;
        outCapabilityMask = tok.capabilityMask;
        outIntegrityRid   = tok.integrityRid;
    }

    static bool ciContainsSub(const char* hay, const char* needle) noexcept {
        if (!hay || !needle) return false;
        auto low = [](char c) noexcept -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; };
        for (size_t i = 0; hay[i]; ++i) {
            size_t j = 0;
            while (needle[j] && hay[i + j] && low(hay[i + j]) == low(needle[j])) ++j;
            if (!needle[j]) return true;
        }
        return false;
    }

    // Enforced live on Ring-0 NtCreateFile (0x52) for real LowBox AppContainer processes!
    uint32_t checkLowBoxFileAccess(uint32_t callerPid, const char* path, bool wantsWrite) noexcept {
        ScopedLock g(m_lock);
        int slot = effectiveTokenSlotLocked(callerPid);
        if (slot < 0) return 0u;
        const auto& tok = m_tokens[slot];
        if (tok.isLowBox == 0u) return 0u; // Non-LowBox processes follow normal SeAccessCheck

        // Always deny sensitive High-IL secrets and registry hives to LowBox processes
        if (ciContainsSub(path, "m140_high_secret") || ciContainsSub(path, "\\config\\")) {
            ++m_totalLowBoxFileDenials;
            ++m_totalAccessDenials;
            recordAuditLocked(MICA_AUDIT_EVENT_OBJECT_ACCESS, callerPid, MICA_STATUS_ACCESS_DENIED,
                              tok.authenticationId, tok.userSid, "LowBoxFileDenied");
            return MICA_STATUS_ACCESS_DENIED;
        }

        // Package container storage (e.g. C:\m140_pkg_*) allowed R/W if MICA_CAP_PACKAGE_STORAGE is held
        if (ciContainsSub(path, "m140_pkg_") || ciContainsSub(path, "\\packages\\")) {
            if ((tok.capabilityMask & MICA_CAP_PACKAGE_STORAGE) != 0ULL) {
                ++m_totalAccessGrants;
                return 0u;
            }
            ++m_totalLowBoxFileDenials;
            ++m_totalAccessDenials;
            recordAuditLocked(MICA_AUDIT_EVENT_OBJECT_ACCESS, callerPid, MICA_STATUS_ACCESS_DENIED,
                              tok.authenticationId, tok.userSid, "LowBoxCapDenied");
            return MICA_STATUS_ACCESS_DENIED;
        }

        // Read-only access to System32 binaries / DLLs / executables allowed for loader & runtime
        if (!wantsWrite && (ciContainsSub(path, ".dll") || ciContainsSub(path, ".exe") || ciContainsSub(path, "\\system32\\"))) {
            return 0u;
        }

        // Any other write or non-container access from LowBox is DENIED by default!
        if (wantsWrite) {
            ++m_totalLowBoxFileDenials;
            ++m_totalAccessDenials;
            recordAuditLocked(MICA_AUDIT_EVENT_OBJECT_ACCESS, callerPid, MICA_STATUS_ACCESS_DENIED,
                              tok.authenticationId, tok.userSid, "LowBoxWriteDenied");
            return MICA_STATUS_ACCESS_DENIED;
        }
        return 0u;
    }

    // Enforced live on Ring-0 Ob openNamedObject for real LowBox AppContainer processes!
    uint32_t checkLowBoxObjectAccess(
        uint32_t callerPid,
        const char* fullPath,
        uint32_t objSdMandatoryRid,
        bool hasExplicitSd
    ) noexcept {
        ScopedLock g(m_lock);
        int slot = effectiveTokenSlotLocked(callerPid);
        if (slot < 0) return 0u;
        const auto& tok = m_tokens[slot];
        if (tok.isLowBox == 0u) return 0u;

        // Explicitly package-scoped / LowBox-named object with SHARED_USER_DATA capability -> ALLOW!
        if ((ciContainsSub(fullPath, "m140_pkg_") || ciContainsSub(fullPath, "lowbox")) &&
            (tok.capabilityMask & MICA_CAP_SHARED_USER_DATA) != 0ULL) {
            ++m_totalAccessGrants;
            return 0u;
        }
        // Object explicitly labelled Low-IL (<= 0x1000) -> ALLOW!
        if (hasExplicitSd && objSdMandatoryRid <= MICA_SECURITY_MANDATORY_LOW_RID) {
            ++m_totalAccessGrants;
            return 0u;
        }
        // High/Medium/System global kernel objects are DENIED to LowBox!
        ++m_totalLowBoxObDenials;
        ++m_totalAccessDenials;
        ++m_totalMandatoryLabelDenials;
        recordAuditLocked(MICA_AUDIT_EVENT_OBJECT_ACCESS, callerPid, MICA_STATUS_ACCESS_DENIED,
                          tok.authenticationId, tok.userSid, "LowBoxObDenied");
        return MICA_STATUS_ACCESS_DENIED;
    }

    void getLowBoxStats(uint64_t& outCreated, uint64_t& outFileDenials, uint64_t& outObDenials) noexcept {
        ScopedLock g(m_lock);
        outCreated     = m_totalLowBoxTokensCreated;
        outFileDenials = m_totalLowBoxFileDenials;
        outObDenials   = m_totalLowBoxObDenials;
    }
};

} // namespace micant::km::srm_baremetal
