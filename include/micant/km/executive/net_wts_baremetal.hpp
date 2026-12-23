#pragma once
/**
 * @file net_wts_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 Terminal Services (WTS Sessions) &
 *        LAN Manager (Users, Local Groups, Shares, Server/Workstation) Executive
 *        (Milestone 75).
 *
 * IRQ-spinlocked across BSP & AP Cores 1..3. Zero host STL, zero proprietary headers.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/net_wts.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::net_wts_baremetal {

class BareMetalNetWtsEngine {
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

    static constexpr size_t MAX_SESSIONS     = 8u;
    static constexpr size_t MAX_WTS_HANDLES  = 64u;
    static constexpr size_t MAX_USERS        = 16u;
    static constexpr size_t MAX_GROUPS       = 16u;
    static constexpr size_t MAX_SHARES       = 16u;

    static BareMetalNetWtsEngine& get() noexcept {
        static BareMetalNetWtsEngine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard lk(m_lock);
        if (m_initialized) return;
        std::memset(m_sessions, 0, sizeof(m_sessions));
        std::memset(m_handles,  0, sizeof(m_handles));
        std::memset(m_users,    0, sizeof(m_users));
        std::memset(m_groups,   0, sizeof(m_groups));
        std::memset(m_shares,   0, sizeof(m_shares));

        // 1. Canonical Windows NT Terminal Sessions (Session 0 Services, Session 1 Console, 65536 RDP-Tcp)
        addSessionLocked(0u, micant::abi::MICA_WTS_STATE_DISCONNECTED, 0u, "Services", "SYSTEM", "NT AUTHORITY", "");
        addSessionLocked(1u, micant::abi::MICA_WTS_STATE_ACTIVE,       0u, "Console",  "Daniel", "MICANT",       "MICANT-WORKSTAT");
        addSessionLocked(65536u, micant::abi::MICA_WTS_STATE_LISTEN,   2u, "RDP-Tcp",  "",       "",             "");

        // 2. Canonical NT SAM Local Users (protected built-ins cannot be deleted!)
        addUserInternalLocked("Administrator", "Built-in Administrator", "Built-in account for administering the computer", "C:\\Users\\Administrator",
                              micant::abi::MICA_LM_USER_PRIV_ADMIN,
                              micant::abi::MICA_LM_UF_SCRIPT | micant::abi::MICA_LM_UF_NORMAL_ACCOUNT | micant::abi::MICA_LM_UF_DONT_EXPIRE_PWD,
                              500u, true);
        addUserInternalLocked("Guest", "Built-in Guest", "Built-in account for guest access", "C:\\Users\\Guest",
                              micant::abi::MICA_LM_USER_PRIV_GUEST,
                              micant::abi::MICA_LM_UF_SCRIPT | micant::abi::MICA_LM_UF_NORMAL_ACCOUNT,
                              501u, true);
        addUserInternalLocked("Daniel", "Daniel Elliott", "MicaNT Sovereign Workstation Administrator", "C:\\Users\\Daniel",
                              micant::abi::MICA_LM_USER_PRIV_ADMIN,
                              micant::abi::MICA_LM_UF_SCRIPT | micant::abi::MICA_LM_UF_NORMAL_ACCOUNT | micant::abi::MICA_LM_UF_DONT_EXPIRE_PWD,
                              1001u, true);

        // 3. Canonical NT Local Groups
        addGroupInternalLocked("Administrators", "Administrators have complete and unrestricted access to the computer", 544u, 2u, true);
        addGroupInternalLocked("Users", "Users are prevented from making accidental or intentional system-wide changes", 545u, 3u, true);
        addGroupInternalLocked("Guests", "Guests have the same access as members of the Users group by default", 546u, 1u, true);
        addGroupInternalLocked("Remote Desktop Users", "Members in this group are granted the right to logon remotely", 555u, 1u, true);

        // 4. Canonical NT LAN Manager Shares
        addShareInternalLocked("ADMIN$", "Remote Admin", "C:\\Windows",
                               micant::abi::MICA_LM_STYPE_DISKTREE | micant::abi::MICA_LM_STYPE_SPECIAL, 0x1Fu, true);
        addShareInternalLocked("C$", "Default share", "C:\\",
                               micant::abi::MICA_LM_STYPE_DISKTREE | micant::abi::MICA_LM_STYPE_SPECIAL, 0x1Fu, true);
        addShareInternalLocked("IPC$", "Remote IPC", "",
                               micant::abi::MICA_LM_STYPE_IPC | micant::abi::MICA_LM_STYPE_SPECIAL, 0x01u, true);
        addShareInternalLocked("Users", "MicaNT User Profiles", "C:\\Users",
                               micant::abi::MICA_LM_STYPE_DISKTREE, 0x1Fu, false);

        m_nextUserRid  = 1002u;
        m_nextGroupRid = 1100u;
        m_initialized  = true;
    }

    static bool isWtsServerHandle(uint64_t h) noexcept {
        return (h & 0xFF000000ULL) == micant::abi::MICA_WTS_SERVER_HANDLE_TAG;
    }

    uint32_t openWtsServer(uint32_t ownerPid, const char* serverName, uint64_t& outHandle) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        outHandle = 0ULL;
        for (size_t i = 0; i < MAX_WTS_HANDLES; ++i) {
            if (!m_handles[i].inUse) {
                m_handles[i].inUse    = true;
                m_handles[i].ownerPid = ownerPid;
                copyStr(m_handles[i].serverName, (serverName && serverName[0]) ? serverName : "MICANT-WORKSTAT",
                        sizeof(m_handles[i].serverName));
                outHandle = micant::abi::MICA_WTS_SERVER_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
                ++m_wtsHandlesOpened;
                ++m_wtsHandlesActive;
                return micant::abi::MICA_NERR_SUCCESS;
            }
        }
        return 8u; // ERROR_NOT_ENOUGH_MEMORY
    }

    bool closeWtsServer(uint32_t ownerPid, uint64_t handle) noexcept {
        if (!isWtsServerHandle(handle)) return false;
        IrqTicketGuard lk(m_lock);
        size_t idx = static_cast<size_t>((handle & 0x00FFFFFFULL) - 1u);
        if (idx >= MAX_WTS_HANDLES || !m_handles[idx].inUse) return false;
        if (ownerPid != 0u && m_handles[idx].ownerPid != ownerPid) return false;
        m_handles[idx].inUse = false;
        m_handles[idx].ownerPid = 0u;
        if (m_wtsHandlesActive > 0u) --m_wtsHandlesActive;
        return true;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_WTS_HANDLES; ++i) {
            if (m_handles[i].inUse && m_handles[i].ownerPid == pid) {
                m_handles[i].inUse = false;
                m_handles[i].ownerPid = 0u;
                if (m_wtsHandlesActive > 0u) --m_wtsHandlesActive;
                ++m_wtsHandlesAutoReclaimed;
            }
        }
    }

    static uint32_t sessionIdForPid(uint32_t pid) noexcept {
        // Canonical Windows NT Session 0 Isolation:
        //   PID 0 (Idle), PID 4 (System), and service-range PIDs (< 1000) -> Session 0 (Services)
        //   Interactive Ring-3 user processes (PID >= 1000)               -> Session 1 (Console)
        return (pid < 1000u) ? 0u : 1u;
    }

    uint32_t enumSessions(
        micant::abi::MicaWtsSessionRecord* dst, uint32_t maxCount,
        uint32_t sess0Procs, uint32_t sess1Procs,
        uint32_t& outCount, uint32_t& outTotal
    ) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_wtsQueriesTotal;
        outCount = 0u;
        outTotal = 0u;
        for (size_t i = 0; i < MAX_SESSIONS; ++i) {
            if (!m_sessions[i].inUse) continue;
            ++outTotal;
            if (dst && outCount < maxCount) {
                dst[outCount] = m_sessions[i].rec;
                if (dst[outCount].sessionId == 0u) dst[outCount].activeProcessCount = sess0Procs;
                else if (dst[outCount].sessionId == 1u) dst[outCount].activeProcessCount = sess1Procs;
                ++outCount;
            }
        }
        return micant::abi::MICA_NERR_SUCCESS;
    }

    uint32_t querySession(
        uint32_t callerPid, uint32_t reqSessionId,
        uint32_t sess0Procs, uint32_t sess1Procs,
        micant::abi::MicaWtsSessionRecord& outRec
    ) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_wtsQueriesTotal;
        uint32_t sid = (reqSessionId == micant::abi::MICA_WTS_CURRENT_SESSION)
                     ? sessionIdForPid(callerPid) : reqSessionId;
        for (size_t i = 0; i < MAX_SESSIONS; ++i) {
            if (m_sessions[i].inUse && m_sessions[i].rec.sessionId == sid) {
                outRec = m_sessions[i].rec;
                if (sid == 0u) outRec.activeProcessCount = sess0Procs;
                else if (sid == 1u) outRec.activeProcessCount = sess1Procs;
                return micant::abi::MICA_NERR_SUCCESS;
            }
        }
        return 7022u; // ERROR_CTX_WINSTATION_NOT_FOUND
    }

    uint32_t enumUsers(micant::abi::MicaLmUserRecord* dst, uint32_t maxCount, uint32_t& outCount, uint32_t& outTotal) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_lmCrudOpsTotal;
        outCount = 0u;
        outTotal = 0u;
        for (size_t i = 0; i < MAX_USERS; ++i) {
            if (!m_users[i].inUse) continue;
            ++outTotal;
            if (dst && outCount < maxCount) dst[outCount++] = m_users[i].rec;
        }
        return micant::abi::MICA_NERR_SUCCESS;
    }

    uint32_t getUser(const char* name, micant::abi::MicaLmUserRecord& outRec) noexcept {
        if (!m_initialized) initialize();
        if (!name || !name[0]) return micant::abi::MICA_NERR_USER_NOT_FOUND;
        IrqTicketGuard lk(m_lock);
        ++m_lmCrudOpsTotal;
        for (size_t i = 0; i < MAX_USERS; ++i) {
            if (m_users[i].inUse && eqICase(m_users[i].rec.name, name)) {
                outRec = m_users[i].rec;
                return micant::abi::MICA_NERR_SUCCESS;
            }
        }
        return micant::abi::MICA_NERR_USER_NOT_FOUND;
    }

    uint32_t addUser(const char* name, const char* comment, const char* homeDir, uint32_t privLevel, uint32_t flags) noexcept {
        if (!m_initialized) initialize();
        if (!name || !name[0]) return 87u;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_USERS; ++i) {
            if (m_users[i].inUse && eqICase(m_users[i].rec.name, name)) {
                return micant::abi::MICA_NERR_USER_EXISTS;
            }
        }
        if (privLevel > micant::abi::MICA_LM_USER_PRIV_ADMIN) privLevel = micant::abi::MICA_LM_USER_PRIV_USER;
        if (flags == 0u) flags = micant::abi::MICA_LM_UF_SCRIPT | micant::abi::MICA_LM_UF_NORMAL_ACCOUNT;
        if (!addUserInternalLocked(name, name, comment ? comment : "", homeDir ? homeDir : "", privLevel, flags, m_nextUserRid++, false)) {
            return 8u;
        }
        ++m_lmCrudOpsTotal;
        return micant::abi::MICA_NERR_SUCCESS;
    }

    uint32_t delUser(const char* name) noexcept {
        if (!m_initialized) initialize();
        if (!name || !name[0]) return micant::abi::MICA_NERR_USER_NOT_FOUND;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_USERS; ++i) {
            if (m_users[i].inUse && eqICase(m_users[i].rec.name, name)) {
                if (m_users[i].isBuiltIn) return 5u; // ERROR_ACCESS_DENIED
                m_users[i].inUse = false;
                ++m_lmCrudOpsTotal;
                return micant::abi::MICA_NERR_SUCCESS;
            }
        }
        return micant::abi::MICA_NERR_USER_NOT_FOUND;
    }

    uint32_t enumGroups(micant::abi::MicaLmGroupRecord* dst, uint32_t maxCount, uint32_t& outCount, uint32_t& outTotal) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_lmCrudOpsTotal;
        outCount = 0u;
        outTotal = 0u;
        for (size_t i = 0; i < MAX_GROUPS; ++i) {
            if (!m_groups[i].inUse) continue;
            ++outTotal;
            if (dst && outCount < maxCount) dst[outCount++] = m_groups[i].rec;
        }
        return micant::abi::MICA_NERR_SUCCESS;
    }

    uint32_t addGroup(const char* name, const char* comment) noexcept {
        if (!m_initialized) initialize();
        if (!name || !name[0]) return 87u;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_GROUPS; ++i) {
            if (m_groups[i].inUse && eqICase(m_groups[i].rec.name, name)) {
                return micant::abi::MICA_NERR_GROUP_EXISTS;
            }
        }
        if (!addGroupInternalLocked(name, comment ? comment : "", m_nextGroupRid++, 0u, false)) {
            return 8u;
        }
        ++m_lmCrudOpsTotal;
        return micant::abi::MICA_NERR_SUCCESS;
    }

    uint32_t delGroup(const char* name) noexcept {
        if (!m_initialized) initialize();
        if (!name || !name[0]) return micant::abi::MICA_NERR_GROUP_NOT_FOUND;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_GROUPS; ++i) {
            if (m_groups[i].inUse && eqICase(m_groups[i].rec.name, name)) {
                if (m_groups[i].isBuiltIn) return 5u;
                m_groups[i].inUse = false;
                ++m_lmCrudOpsTotal;
                return micant::abi::MICA_NERR_SUCCESS;
            }
        }
        return micant::abi::MICA_NERR_GROUP_NOT_FOUND;
    }

    uint32_t enumUserGroups(const char* userName, micant::abi::MicaLmGroupRecord* dst, uint32_t maxCount, uint32_t& outCount, uint32_t& outTotal) noexcept {
        if (!m_initialized) initialize();
        if (!userName || !userName[0]) return micant::abi::MICA_NERR_USER_NOT_FOUND;
        IrqTicketGuard lk(m_lock);
        ++m_lmCrudOpsTotal;
        const UserEntry* u = nullptr;
        for (size_t i = 0; i < MAX_USERS; ++i) {
            if (m_users[i].inUse && eqICase(m_users[i].rec.name, userName)) { u = &m_users[i]; break; }
        }
        if (!u) return micant::abi::MICA_NERR_USER_NOT_FOUND;
        outCount = 0u;
        outTotal = 0u;
        for (size_t i = 0; i < MAX_GROUPS; ++i) {
            if (!m_groups[i].inUse) continue;
            bool member = false;
            if (u->rec.privLevel == micant::abi::MICA_LM_USER_PRIV_ADMIN) {
                member = eqICase(m_groups[i].rec.name, "Administrators") || eqICase(m_groups[i].rec.name, "Users");
            } else if (u->rec.privLevel == micant::abi::MICA_LM_USER_PRIV_GUEST) {
                member = eqICase(m_groups[i].rec.name, "Guests");
            } else {
                member = eqICase(m_groups[i].rec.name, "Users");
            }
            if (member) {
                ++outTotal;
                if (dst && outCount < maxCount) dst[outCount++] = m_groups[i].rec;
            }
        }
        return micant::abi::MICA_NERR_SUCCESS;
    }

    uint32_t enumShares(micant::abi::MicaLmShareRecord* dst, uint32_t maxCount, uint32_t& outCount, uint32_t& outTotal) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_lmCrudOpsTotal;
        outCount = 0u;
        outTotal = 0u;
        for (size_t i = 0; i < MAX_SHARES; ++i) {
            if (!m_shares[i].inUse) continue;
            ++outTotal;
            if (dst && outCount < maxCount) dst[outCount++] = m_shares[i].rec;
        }
        return micant::abi::MICA_NERR_SUCCESS;
    }

    uint32_t getShare(const char* netName, micant::abi::MicaLmShareRecord& outRec) noexcept {
        if (!m_initialized) initialize();
        if (!netName || !netName[0]) return micant::abi::MICA_NERR_NET_NAME_NOT_FOUND;
        IrqTicketGuard lk(m_lock);
        ++m_lmCrudOpsTotal;
        for (size_t i = 0; i < MAX_SHARES; ++i) {
            if (m_shares[i].inUse && eqICase(m_shares[i].rec.netName, netName)) {
                outRec = m_shares[i].rec;
                return micant::abi::MICA_NERR_SUCCESS;
            }
        }
        return micant::abi::MICA_NERR_NET_NAME_NOT_FOUND;
    }

    uint32_t addShare(const char* netName, const char* remark, const char* path, uint32_t shareType, uint32_t perms) noexcept {
        if (!m_initialized) initialize();
        if (!netName || !netName[0]) return 87u;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_SHARES; ++i) {
            if (m_shares[i].inUse && eqICase(m_shares[i].rec.netName, netName)) {
                return micant::abi::MICA_NERR_DUPLICATE_SHARE;
            }
        }
        if (!addShareInternalLocked(netName, remark ? remark : "", path ? path : "", shareType, perms ? perms : 0x1Fu, false)) {
            return 8u;
        }
        ++m_lmCrudOpsTotal;
        return micant::abi::MICA_NERR_SUCCESS;
    }

    uint32_t delShare(const char* netName) noexcept {
        if (!m_initialized) initialize();
        if (!netName || !netName[0]) return micant::abi::MICA_NERR_NET_NAME_NOT_FOUND;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_SHARES; ++i) {
            if (m_shares[i].inUse && eqICase(m_shares[i].rec.netName, netName)) {
                if (m_shares[i].isBuiltIn) return 5u;
                m_shares[i].inUse = false;
                ++m_lmCrudOpsTotal;
                return micant::abi::MICA_NERR_SUCCESS;
            }
        }
        return micant::abi::MICA_NERR_NET_NAME_NOT_FOUND;
    }

    void queryServerInfo(micant::abi::MicaLmServerInfo& outInfo) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        std::memset(&outInfo, 0, sizeof(outInfo));
        outInfo.platformId    = micant::abi::MICA_LM_PLATFORM_ID_NT;
        outInfo.verMajor      = 10u;
        outInfo.verMinor      = 0u;
        outInfo.serverType    = micant::abi::MICA_LM_SV_TYPE_WORKSTATION |
                                micant::abi::MICA_LM_SV_TYPE_SERVER |
                                micant::abi::MICA_LM_SV_TYPE_NT;
        outInfo.loggedOnUsers = 1u;
        copyStr(outInfo.computerName, "MICANT-WORKSTAT", sizeof(outInfo.computerName));
        copyStr(outInfo.lanGroup,     "WORKGROUP", sizeof(outInfo.lanGroup));
        copyStr(outInfo.comment,      "MicaNT 10.0 Sovereign Workstation", sizeof(outInfo.comment));
        copyStr(outInfo.lanRoot,      "C:\\Windows", sizeof(outInfo.lanRoot));
    }

    void recordApCall() noexcept {
        __atomic_add_fetch(&m_apNetWtsCalls, 1u, __ATOMIC_RELAXED);
    }

    void fillTelemetry(micant::abi::MicaNetWts75Telemetry& tel, uint32_t wdkCalls) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        std::memset(&tel, 0, sizeof(tel));
        uint32_t sessCnt = 0u, usrCnt = 0u, grpCnt = 0u, shrCnt = 0u;
        for (size_t i = 0; i < MAX_SESSIONS; ++i) if (m_sessions[i].inUse) ++sessCnt;
        for (size_t i = 0; i < MAX_USERS;    ++i) if (m_users[i].inUse)    ++usrCnt;
        for (size_t i = 0; i < MAX_GROUPS;   ++i) if (m_groups[i].inUse)   ++grpCnt;
        for (size_t i = 0; i < MAX_SHARES;   ++i) if (m_shares[i].inUse)   ++shrCnt;
        tel.magic                   = micant::abi::MICA_NET_WTS75_MAGIC;
        tel.wtsSessionsTotal        = sessCnt;
        tel.wtsHandlesOpened        = m_wtsHandlesOpened;
        tel.wtsHandlesActive        = m_wtsHandlesActive;
        tel.wtsHandlesAutoReclaimed = m_wtsHandlesAutoReclaimed;
        tel.wtsQueriesTotal         = m_wtsQueriesTotal;
        tel.lmUsersCount            = usrCnt;
        tel.lmGroupsCount           = grpCnt;
        tel.lmSharesCount           = shrCnt;
        tel.lmCrudOpsTotal          = m_lmCrudOpsTotal;
        tel.apNetWtsCalls           = __atomic_load_n(&m_apNetWtsCalls, __ATOMIC_RELAXED);
        tel.wdkNetWtsCalls          = wdkCalls;
        tel.wdkExportCount          = 232u;
        tel.knownDllCount           = 30u;
    }

private:
    BareMetalNetWtsEngine() noexcept = default;

    struct SessionEntry { bool inUse; micant::abi::MicaWtsSessionRecord rec; };
    struct WtsHandleEntry { bool inUse; uint32_t ownerPid; char serverName[32]; };
    struct UserEntry { bool inUse; bool isBuiltIn; micant::abi::MicaLmUserRecord rec; };
    struct GroupEntry { bool inUse; bool isBuiltIn; micant::abi::MicaLmGroupRecord rec; };
    struct ShareEntry { bool inUse; bool isBuiltIn; micant::abi::MicaLmShareRecord rec; };

    static char toLowerCh(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    }
    static bool eqICase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) { if (toLowerCh(*a) != toLowerCh(*b)) return false; ++a; ++b; }
        return *a == '\0' && *b == '\0';
    }
    static void copyStr(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    void addSessionLocked(uint32_t sid, uint32_t st, uint32_t proto, const char* ws, const char* user, const char* dom, const char* cli) noexcept {
        for (size_t i = 0; i < MAX_SESSIONS; ++i) {
            if (!m_sessions[i].inUse) {
                m_sessions[i].inUse = true;
                auto& r = m_sessions[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.sessionId          = sid;
                r.state              = st;
                r.clientProtocolType = proto;
                copyStr(r.winStationName, ws,   sizeof(r.winStationName));
                copyStr(r.userName,       user, sizeof(r.userName));
                copyStr(r.domainName,     dom,  sizeof(r.domainName));
                copyStr(r.clientName,     cli,  sizeof(r.clientName));
                return;
            }
        }
    }

    bool addUserInternalLocked(const char* name, const char* full, const char* comment, const char* home,
                               uint32_t priv, uint32_t flags, uint32_t rid, bool builtIn) noexcept {
        for (size_t i = 0; i < MAX_USERS; ++i) {
            if (!m_users[i].inUse) {
                m_users[i].inUse     = true;
                m_users[i].isBuiltIn = builtIn;
                auto& r = m_users[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.privLevel   = priv;
                r.flags       = flags;
                r.passwordAge = 86400u;
                r.rid         = rid;
                copyStr(r.name,     name,    sizeof(r.name));
                copyStr(r.fullName, full,    sizeof(r.fullName));
                copyStr(r.comment,  comment, sizeof(r.comment));
                copyStr(r.homeDir,  home,    sizeof(r.homeDir));
                return true;
            }
        }
        return false;
    }

    bool addGroupInternalLocked(const char* name, const char* comment, uint32_t rid, uint32_t members, bool builtIn) noexcept {
        for (size_t i = 0; i < MAX_GROUPS; ++i) {
            if (!m_groups[i].inUse) {
                m_groups[i].inUse     = true;
                m_groups[i].isBuiltIn = builtIn;
                auto& r = m_groups[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.rid         = rid;
                r.memberCount = members;
                copyStr(r.name,    name,    sizeof(r.name));
                copyStr(r.comment, comment, sizeof(r.comment));
                return true;
            }
        }
        return false;
    }

    bool addShareInternalLocked(const char* netName, const char* remark, const char* path,
                                uint32_t shareType, uint32_t perms, bool builtIn) noexcept {
        for (size_t i = 0; i < MAX_SHARES; ++i) {
            if (!m_shares[i].inUse) {
                m_shares[i].inUse     = true;
                m_shares[i].isBuiltIn = builtIn;
                auto& r = m_shares[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.shareType   = shareType;
                r.permissions = perms;
                r.maxUses     = 0xFFFFFFFFu;
                r.currentUses = 0u;
                copyStr(r.netName, netName, sizeof(r.netName));
                copyStr(r.remark,  remark,  sizeof(r.remark));
                copyStr(r.path,    path,    sizeof(r.path));
                return true;
            }
        }
        return false;
    }

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool            m_initialized{false};
    SessionEntry    m_sessions[MAX_SESSIONS]{};
    WtsHandleEntry  m_handles[MAX_WTS_HANDLES]{};
    UserEntry       m_users[MAX_USERS]{};
    GroupEntry      m_groups[MAX_GROUPS]{};
    ShareEntry      m_shares[MAX_SHARES]{};
    uint32_t        m_nextUserRid{1002u};
    uint32_t        m_nextGroupRid{1100u};
    uint32_t        m_wtsHandlesOpened{0u};
    uint32_t        m_wtsHandlesActive{0u};
    uint32_t        m_wtsHandlesAutoReclaimed{0u};
    uint32_t        m_wtsQueriesTotal{0u};
    uint32_t        m_lmCrudOpsTotal{0u};
    volatile uint32_t m_apNetWtsCalls{0u};
};

} // namespace micant::km::net_wts_baremetal
