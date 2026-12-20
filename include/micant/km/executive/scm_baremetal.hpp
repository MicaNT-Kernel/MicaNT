#pragma once
/**
 * @file scm_baremetal.hpp
 * @brief Freestanding Ring-0 Service Control Manager (SCM) Executive Engine
 *        for MicaNT (Milestone 70).
 *
 * SMP-safe (IRQ-disabling spinlock), zero host STL, zero dynamic heap leaks:
 *  - Pre-seeded canonical NT kernel & system services (Ntfs, Tcpip, Win32k,
 *    FltMgr, MicaDiag, EventLog, LSM)
 *  - Full Win32 SCM handle table (disjoint tags 0x56000000 SCM / 0x58000000 Svc)
 *  - Complete service lifecycle: CreateService, OpenService, StartService,
 *    ControlService (STOP/PAUSE/CONTINUE/INTERROGATE), QueryServiceStatus[Ex],
 *    QueryServiceConfig, ChangeServiceConfig, EnumServicesStatusEx,
 *    SetServiceStatus, DeleteService (deferred delete-pending until last close!)
 *  - Automatic per-PID handle reclamation on process exit/crash!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/scm_diag.hpp"

namespace micant::km::scm_baremetal {

class BareMetalScmEngine {
public:
    static constexpr size_t MAX_SERVICES = 32;
    static constexpr size_t MAX_HANDLES  = 64;

private:
    struct ScmSpinLock {
        volatile uint32_t locked{0};
        uint64_t lockIrqSave() noexcept {
            uint64_t rflags = 0;
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
            while (__atomic_exchange_n(&locked, 1u, __ATOMIC_ACQUIRE) != 0u) {
                __asm__ __volatile__("pause" ::: "memory");
            }
            return rflags;
        }
        void unlockIrqRestore(uint64_t rflags) noexcept {
            __atomic_store_n(&locked, 0u, __ATOMIC_RELEASE);
            if ((rflags & 0x200ULL) != 0ULL) {
                __asm__ __volatile__("sti" ::: "memory");
            }
        }
    };

    struct ServiceEntry {
        bool     inUse{false};
        bool     builtIn{false};
        bool     deletePending{false};
        uint32_t openRefCount{0};
        uint32_t serviceType{0};
        uint32_t startType{0};
        uint32_t errorControl{1};
        uint32_t currentState{micant::abi::MICA_SERVICE_STOPPED};
        uint32_t controlsAccepted{0};
        uint32_t win32ExitCode{0};
        uint32_t serviceSpecificExitCode{0};
        uint32_t checkPoint{0};
        uint32_t waitHint{0};
        uint32_t processId{0};
        char     serviceName[48]{};
        char     displayName[64]{};
        char     binaryPath[96]{};
    };

    struct HandleEntry {
        bool     inUse{false};
        bool     isManager{false};
        uint32_t ownerPid{0};
        uint32_t serviceIdx{0};
        uint32_t desiredAccess{0};
        uint64_t handleValue{0};
    };

    ScmSpinLock  m_lock{};
    bool         m_initialized{false};
    ServiceEntry m_services[MAX_SERVICES]{};
    HandleEntry  m_handles[MAX_HANDLES]{};
    uint32_t     m_nextSyntheticPid{3100};

    // Telemetry counters
    uint32_t m_scmHandlesOpened{0};
    uint32_t m_scmHandlesActive{0};
    uint32_t m_svcHandlesOpened{0};
    uint32_t m_svcHandlesActive{0};
    uint32_t m_servicesCreated{0};
    uint32_t m_servicesDeleted{0};
    uint32_t m_serviceStarts{0};
    uint32_t m_serviceControls{0};
    uint32_t m_serviceEnums{0};
    uint32_t m_handlesAutoReclaimed{0};

    static char toLowerA(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    }

    static bool strEqI(const char* a, const char* b) noexcept {
        size_t i = 0;
        while (a[i] && b[i]) {
            if (toLowerA(a[i]) != toLowerA(b[i])) return false;
            ++i;
        }
        return a[i] == '\0' && b[i] == '\0';
    }

    static void copyStr(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    void seedBuiltInLocked(
        const char* name,
        const char* disp,
        const char* bin,
        uint32_t svcType,
        uint32_t startType,
        uint32_t state,
        uint32_t pid
    ) noexcept {
        for (size_t i = 0; i < MAX_SERVICES; ++i) {
            if (!m_services[i].inUse) {
                auto& s = m_services[i];
                s = ServiceEntry{};
                s.inUse        = true;
                s.builtIn      = true;
                s.serviceType  = svcType;
                s.startType    = startType;
                s.errorControl = 1u;
                s.currentState = state;
                s.controlsAccepted = (state == micant::abi::MICA_SERVICE_RUNNING)
                    ? (micant::abi::MICA_SERVICE_ACCEPT_STOP | micant::abi::MICA_SERVICE_ACCEPT_SHUTDOWN)
                    : 0u;
                s.processId = pid;
                copyStr(s.serviceName, sizeof(s.serviceName), name);
                copyStr(s.displayName, sizeof(s.displayName), disp);
                copyStr(s.binaryPath, sizeof(s.binaryPath), bin);
                return;
            }
        }
    }

    void ensureSeededLocked() noexcept {
        if (m_initialized) return;
        m_initialized = true;
        using namespace micant::abi;
        seedBuiltInLocked("Ntfs",     "NT File System Driver",     "\\SystemRoot\\System32\\drivers\\ntfs.sys",     MICA_SERVICE_FILE_SYSTEM_DRIVER, MICA_SERVICE_BOOT_START,   MICA_SERVICE_RUNNING, 4u);
        seedBuiltInLocked("FltMgr",   "Filter Manager Driver",     "\\SystemRoot\\System32\\drivers\\fltmgr.sys",   MICA_SERVICE_FILE_SYSTEM_DRIVER, MICA_SERVICE_BOOT_START,   MICA_SERVICE_RUNNING, 4u);
        seedBuiltInLocked("Tcpip",    "TCP/IP Protocol Driver",    "\\SystemRoot\\System32\\drivers\\tcpip.sys",    MICA_SERVICE_KERNEL_DRIVER,      MICA_SERVICE_SYSTEM_START, MICA_SERVICE_RUNNING, 4u);
        seedBuiltInLocked("Win32k",   "Win32k DWM Graphics",       "\\SystemRoot\\System32\\drivers\\win32k.sys",   MICA_SERVICE_KERNEL_DRIVER,      MICA_SERVICE_SYSTEM_START, MICA_SERVICE_RUNNING, 4u);
        seedBuiltInLocked("MicaDiag", "MicaNT Diagnostics Driver", "\\SystemRoot\\System32\\drivers\\micadiag.sys", MICA_SERVICE_KERNEL_DRIVER,      MICA_SERVICE_BOOT_START,   MICA_SERVICE_RUNNING, 4u);
        seedBuiltInLocked("EventLog", "Windows Event Log",         "C:\\Windows\\System32\\svchost.exe",            MICA_SERVICE_WIN32_SHARE_PROCESS, MICA_SERVICE_AUTO_START,  MICA_SERVICE_RUNNING, 4u);
        seedBuiltInLocked("LSM",      "Local Session Manager",     "C:\\Windows\\System32\\smss.exe",               MICA_SERVICE_WIN32_OWN_PROCESS,   MICA_SERVICE_AUTO_START,  MICA_SERVICE_RUNNING, 4u);
    }

    static void fillStatus(const ServiceEntry& s, micant::abi::MicaServiceStatusProcess& out) noexcept {
        out.dwServiceType             = s.serviceType;
        out.dwCurrentState            = s.currentState;
        out.dwControlsAccepted        = s.controlsAccepted;
        out.dwWin32ExitCode           = s.win32ExitCode;
        out.dwServiceSpecificExitCode = s.serviceSpecificExitCode;
        out.dwCheckPoint              = s.checkPoint;
        out.dwWaitHint                = s.waitHint;
        out.dwProcessId               = s.processId;
        out.dwServiceFlags            = 0u;
    }

    static void fillRecord(const ServiceEntry& s, micant::abi::MicaScmServiceRecord& out) noexcept {
        fillStatus(s, out.status);
        out.startType    = s.startType;
        out.errorControl = s.errorControl;
        out.flags        = (s.builtIn ? 1u : 0u) | (s.deletePending ? 2u : 0u);
        copyStr(out.serviceName, sizeof(out.serviceName), s.serviceName);
        copyStr(out.displayName, sizeof(out.displayName), s.displayName);
        copyStr(out.binaryPath,  sizeof(out.binaryPath),  s.binaryPath);
    }

    int findHandleIdxLocked(uint64_t handleVal, uint32_t ownerPid) const noexcept {
        for (size_t i = 0; i < MAX_HANDLES; ++i) {
            if (m_handles[i].inUse && m_handles[i].handleValue == handleVal &&
                (ownerPid == 0u || m_handles[i].ownerPid == ownerPid)) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    int findServiceIdxLocked(const char* name) const noexcept {
        if (!name || !name[0]) return -1;
        for (size_t i = 0; i < MAX_SERVICES; ++i) {
            if (m_services[i].inUse && strEqI(m_services[i].serviceName, name)) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    uint64_t allocHandleLocked(bool isManager, uint32_t ownerPid, uint32_t svcIdx, uint32_t access) noexcept {
        for (size_t i = 0; i < MAX_HANDLES; ++i) {
            if (!m_handles[i].inUse) {
                uint64_t tag = isManager ? micant::abi::MICA_SCM_HANDLE_TAG : micant::abi::MICA_SVC_HANDLE_TAG;
                uint64_t hv  = tag | static_cast<uint64_t>(i + 1u);
                m_handles[i].inUse         = true;
                m_handles[i].isManager     = isManager;
                m_handles[i].ownerPid      = ownerPid;
                m_handles[i].serviceIdx    = svcIdx;
                m_handles[i].desiredAccess = access;
                m_handles[i].handleValue   = hv;
                if (isManager) {
                    ++m_scmHandlesOpened;
                    ++m_scmHandlesActive;
                } else {
                    ++m_svcHandlesOpened;
                    ++m_svcHandlesActive;
                    if (svcIdx < MAX_SERVICES) m_services[svcIdx].openRefCount++;
                }
                return hv;
            }
        }
        return 0ULL;
    }

    void closeHandleSlotLocked(size_t slotIdx, bool isAutoReclaim) noexcept {
        auto& h = m_handles[slotIdx];
        if (!h.inUse) return;
        const bool wasMgr = h.isManager;
        const uint32_t sIdx = h.serviceIdx;
        h = HandleEntry{};
        if (wasMgr) {
            if (m_scmHandlesActive > 0u) --m_scmHandlesActive;
        } else {
            if (m_svcHandlesActive > 0u) --m_svcHandlesActive;
            if (sIdx < MAX_SERVICES && m_services[sIdx].inUse) {
                if (m_services[sIdx].openRefCount > 0u) m_services[sIdx].openRefCount--;
                if (m_services[sIdx].deletePending && m_services[sIdx].openRefCount == 0u && !m_services[sIdx].builtIn) {
                    m_services[sIdx] = ServiceEntry{};
                    ++m_servicesDeleted;
                }
            }
        }
        if (isAutoReclaim) ++m_handlesAutoReclaimed;
    }

public:
    static BareMetalScmEngine& get() noexcept {
        static BareMetalScmEngine instance{};
        return instance;
    }

    void initialize() noexcept {
        uint64_t fl = m_lock.lockIrqSave();
        ensureSeededLocked();
        m_lock.unlockIrqRestore(fl);
    }

    bool closeHandleIfOwned(uint32_t ownerPid, uint64_t handleVal) noexcept {
        uint64_t tag = handleVal & 0xFF000000ULL;
        if (tag != micant::abi::MICA_SCM_HANDLE_TAG && tag != micant::abi::MICA_SVC_HANDLE_TAG) return false;
        uint64_t fl = m_lock.lockIrqSave();
        int idx = findHandleIdxLocked(handleVal, ownerPid);
        bool ok = (idx >= 0);
        if (ok) closeHandleSlotLocked(static_cast<size_t>(idx), false);
        m_lock.unlockIrqRestore(fl);
        return ok;
    }

    void cleanupProcess(uint32_t ownerPid) noexcept {
        if (ownerPid == 0u) return;
        uint64_t fl = m_lock.lockIrqSave();
        for (size_t i = 0; i < MAX_HANDLES; ++i) {
            if (m_handles[i].inUse && m_handles[i].ownerPid == ownerPid) {
                closeHandleSlotLocked(i, true);
            }
        }
        m_lock.unlockIrqRestore(fl);
    }

    uint32_t executeOp(
        uint32_t ownerPid,
        micant::abi::MicaScmOpReq& req,
        micant::abi::MicaScmServiceRecord* enumOutBuf,
        uint32_t enumOutCap
    ) noexcept {
        using namespace micant::abi;
        uint64_t fl = m_lock.lockIrqSave();
        ensureSeededLocked();
        req.outWin32Error = 0u;

        switch (req.op) {
            case MICA_SCM_OP_OPEN_MANAGER: {
                uint64_t h = allocHandleLocked(true, ownerPid, 0u, req.param0);
                if (h == 0ULL) { req.outWin32Error = 8u; m_lock.unlockIrqRestore(fl); return 0xC000009Au; }
                req.outHandle = h;
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_CLOSE_HANDLE: {
                int idx = findHandleIdxLocked(req.handle, ownerPid);
                if (idx < 0) { req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u; }
                closeHandleSlotLocked(static_cast<size_t>(idx), false);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_CREATE_SERVICE: {
                int mgrIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (mgrIdx < 0 || !m_handles[mgrIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                if (!req.serviceName[0]) {
                    req.outWin32Error = 87u; m_lock.unlockIrqRestore(fl); return 0xC000000Du;
                }
                if (findServiceIdxLocked(req.serviceName) >= 0) {
                    req.outWin32Error = 1073u; // ERROR_SERVICE_EXISTS
                    m_lock.unlockIrqRestore(fl);
                    return 0xC0000035u;
                }
                int freeSvc = -1;
                for (size_t i = 0; i < MAX_SERVICES; ++i) {
                    if (!m_services[i].inUse) { freeSvc = static_cast<int>(i); break; }
                }
                if (freeSvc < 0) { req.outWin32Error = 8u; m_lock.unlockIrqRestore(fl); return 0xC000009Au; }
                auto& s = m_services[freeSvc];
                s = ServiceEntry{};
                s.inUse            = true;
                s.builtIn          = false;
                s.serviceType      = req.param1 ? req.param1 : MICA_SERVICE_WIN32_OWN_PROCESS;
                s.startType        = req.param2;
                s.errorControl     = req.param3;
                s.currentState     = MICA_SERVICE_STOPPED;
                s.controlsAccepted = 0u;
                copyStr(s.serviceName, sizeof(s.serviceName), req.serviceName);
                copyStr(s.displayName, sizeof(s.displayName), req.displayName[0] ? req.displayName : req.serviceName);
                copyStr(s.binaryPath,  sizeof(s.binaryPath),  req.binaryPath);
                uint64_t h = allocHandleLocked(false, ownerPid, static_cast<uint32_t>(freeSvc), req.param0);
                if (h == 0ULL) {
                    s = ServiceEntry{};
                    req.outWin32Error = 8u;
                    m_lock.unlockIrqRestore(fl);
                    return 0xC000009Au;
                }
                ++m_servicesCreated;
                req.outHandle = h;
                fillStatus(s, req.status);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_OPEN_SERVICE: {
                int mgrIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (mgrIdx < 0 || !m_handles[mgrIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                int sIdx = findServiceIdxLocked(req.serviceName);
                if (sIdx < 0) {
                    req.outWin32Error = 1060u; // ERROR_SERVICE_DOES_NOT_EXIST
                    m_lock.unlockIrqRestore(fl);
                    return 0xC0000034u;
                }
                uint64_t h = allocHandleLocked(false, ownerPid, static_cast<uint32_t>(sIdx), req.param0);
                if (h == 0ULL) { req.outWin32Error = 8u; m_lock.unlockIrqRestore(fl); return 0xC000009Au; }
                req.outHandle = h;
                fillStatus(m_services[sIdx], req.status);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_DELETE_SERVICE: {
                int hIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (hIdx < 0 || m_handles[hIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                auto& s = m_services[m_handles[hIdx].serviceIdx];
                if (s.builtIn) {
                    req.outWin32Error = 5u; // ERROR_ACCESS_DENIED on protected kernel boot service
                    m_lock.unlockIrqRestore(fl);
                    return 0xC0000022u;
                }
                if (s.deletePending) {
                    req.outWin32Error = 1072u; // ERROR_SERVICE_MARKED_FOR_DELETE
                    m_lock.unlockIrqRestore(fl);
                    return 0xC0000056u;
                }
                s.deletePending = true;
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_START_SERVICE: {
                int hIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (hIdx < 0 || m_handles[hIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                auto& s = m_services[m_handles[hIdx].serviceIdx];
                if (s.currentState == MICA_SERVICE_RUNNING) {
                    req.outWin32Error = 1056u; // ERROR_SERVICE_ALREADY_RUNNING
                    m_lock.unlockIrqRestore(fl);
                    return 0xC0000001u;
                }
                if (s.startType == MICA_SERVICE_DISABLED) {
                    req.outWin32Error = 1058u; // ERROR_SERVICE_DISABLED
                    m_lock.unlockIrqRestore(fl);
                    return 0xC0000022u;
                }
                s.currentState     = MICA_SERVICE_RUNNING;
                s.controlsAccepted = MICA_SERVICE_ACCEPT_STOP | MICA_SERVICE_ACCEPT_PAUSE_CONTINUE | MICA_SERVICE_ACCEPT_SHUTDOWN;
                s.win32ExitCode    = 0u;
                s.checkPoint       = 0u;
                s.processId        = (s.serviceType & MICA_SERVICE_DRIVER) ? 4u : (++m_nextSyntheticPid);
                ++m_serviceStarts;
                fillStatus(s, req.status);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_CONTROL_SERVICE: {
                int hIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (hIdx < 0 || m_handles[hIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                auto& s = m_services[m_handles[hIdx].serviceIdx];
                uint32_t ctrl = req.param0;
                if (ctrl == MICA_SERVICE_CONTROL_STOP || ctrl == MICA_SERVICE_CONTROL_SHUTDOWN) {
                    if (s.currentState == MICA_SERVICE_STOPPED) {
                        req.outWin32Error = 1062u; // ERROR_SERVICE_NOT_ACTIVE
                        m_lock.unlockIrqRestore(fl);
                        return 0xC0000001u;
                    }
                    s.currentState     = MICA_SERVICE_STOPPED;
                    s.controlsAccepted = 0u;
                    s.processId        = 0u;
                } else if (ctrl == MICA_SERVICE_CONTROL_PAUSE) {
                    if (s.currentState != MICA_SERVICE_RUNNING) {
                        req.outWin32Error = 1062u; m_lock.unlockIrqRestore(fl); return 0xC0000001u;
                    }
                    s.currentState = MICA_SERVICE_PAUSED;
                } else if (ctrl == MICA_SERVICE_CONTROL_CONTINUE) {
                    if (s.currentState != MICA_SERVICE_PAUSED) {
                        req.outWin32Error = 1062u; m_lock.unlockIrqRestore(fl); return 0xC0000001u;
                    }
                    s.currentState = MICA_SERVICE_RUNNING;
                } else if (ctrl == MICA_SERVICE_CONTROL_INTERROGATE) {
                    // Returns live current status unchanged
                } else {
                    req.outWin32Error = 1052u; // ERROR_INVALID_SERVICE_CONTROL
                    m_lock.unlockIrqRestore(fl);
                    return 0xC000000Du;
                }
                ++m_serviceControls;
                fillStatus(s, req.status);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_QUERY_STATUS: {
                int hIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (hIdx < 0 || m_handles[hIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                fillStatus(m_services[m_handles[hIdx].serviceIdx], req.status);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_QUERY_CONFIG: {
                int hIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (hIdx < 0 || m_handles[hIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                const auto& s = m_services[m_handles[hIdx].serviceIdx];
                req.param1 = s.serviceType;
                req.param2 = s.startType;
                req.param3 = s.errorControl;
                fillStatus(s, req.status);
                copyStr(req.serviceName, sizeof(req.serviceName), s.serviceName);
                copyStr(req.displayName, sizeof(req.displayName), s.displayName);
                copyStr(req.binaryPath,  sizeof(req.binaryPath),  s.binaryPath);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_CHANGE_CONFIG: {
                int hIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (hIdx < 0 || m_handles[hIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                auto& s = m_services[m_handles[hIdx].serviceIdx];
                if (req.param1 != 0xFFFFFFFFu) s.serviceType  = req.param1;
                if (req.param2 != 0xFFFFFFFFu) s.startType    = req.param2;
                if (req.param3 != 0xFFFFFFFFu) s.errorControl = req.param3;
                if (req.displayName[0]) copyStr(s.displayName, sizeof(s.displayName), req.displayName);
                if (req.binaryPath[0])  copyStr(s.binaryPath,  sizeof(s.binaryPath),  req.binaryPath);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_ENUM_SERVICES_EX: {
                int mgrIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (mgrIdx < 0 || !m_handles[mgrIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                uint32_t typeFilter  = req.param0 ? req.param0 : (MICA_SERVICE_WIN32 | MICA_SERVICE_DRIVER);
                uint32_t stateFilter = req.param1 ? req.param1 : 3u; // 1=ACTIVE, 2=INACTIVE, 3=STATE_ALL
                uint32_t matched = 0u;
                for (size_t i = 0; i < MAX_SERVICES; ++i) {
                    const auto& s = m_services[i];
                    if (!s.inUse) continue;
                    if ((s.serviceType & typeFilter) == 0u) continue;
                    bool isActive = (s.currentState != MICA_SERVICE_STOPPED);
                    if (stateFilter == 1u && !isActive) continue;
                    if (stateFilter == 2u && isActive) continue;
                    if (enumOutBuf && matched < enumOutCap) {
                        fillRecord(s, enumOutBuf[matched]);
                    }
                    ++matched;
                }
                req.outCount = matched;
                ++m_serviceEnums;
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            case MICA_SCM_OP_SET_STATUS: {
                int hIdx = findHandleIdxLocked(req.handle, ownerPid);
                if (hIdx < 0 || m_handles[hIdx].isManager) {
                    req.outWin32Error = 6u; m_lock.unlockIrqRestore(fl); return 0xC0000008u;
                }
                auto& s = m_services[m_handles[hIdx].serviceIdx];
                if (req.status.dwCurrentState >= MICA_SERVICE_STOPPED && req.status.dwCurrentState <= MICA_SERVICE_PAUSED) {
                    s.currentState     = req.status.dwCurrentState;
                    s.controlsAccepted = req.status.dwControlsAccepted;
                    s.win32ExitCode    = req.status.dwWin32ExitCode;
                    s.checkPoint       = req.status.dwCheckPoint;
                    s.waitHint         = req.status.dwWaitHint;
                    if (s.currentState == MICA_SERVICE_RUNNING && s.processId == 0u) s.processId = ownerPid;
                    if (s.currentState == MICA_SERVICE_STOPPED) s.processId = 0u;
                }
                fillStatus(s, req.status);
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            default:
                req.outWin32Error = 87u;
                m_lock.unlockIrqRestore(fl);
                return 0xC000000Du;
        }
    }

    void fillTelemetry(
        uint32_t bugCheckReg,
        uint32_t bugCheckAct,
        uint32_t wdkDiagCalls,
        uint32_t wdkExportCount,
        micant::abi::MicaDiag70Telemetry& out
    ) noexcept {
        uint64_t fl = m_lock.lockIrqSave();
        ensureSeededLocked();
        uint32_t activeSvcs = 0u;
        for (size_t i = 0; i < MAX_SERVICES; ++i) if (m_services[i].inUse) ++activeSvcs;
        out = micant::abi::MicaDiag70Telemetry{};
        out.magic                       = micant::abi::MICA_DIAG70_MAGIC;
        out.scmHandlesOpened            = m_scmHandlesOpened;
        out.scmHandlesActive            = m_scmHandlesActive;
        out.svcHandlesOpened            = m_svcHandlesOpened;
        out.svcHandlesActive            = m_svcHandlesActive;
        out.servicesCreated             = m_servicesCreated;
        out.servicesDeleted             = m_servicesDeleted;
        out.servicesActive              = activeSvcs;
        out.serviceStarts               = m_serviceStarts;
        out.serviceControls             = m_serviceControls;
        out.serviceEnums                = m_serviceEnums;
        out.handlesAutoReclaimed        = m_handlesAutoReclaimed;
        out.bugCheckCallbacksRegistered = bugCheckReg;
        out.bugCheckCallbacksActive     = bugCheckAct;
        out.wdkDiagCalls                = wdkDiagCalls;
        out.wdkExportCount              = wdkExportCount;
        m_lock.unlockIrqRestore(fl);
    }
};

} // namespace micant::km::scm_baremetal
