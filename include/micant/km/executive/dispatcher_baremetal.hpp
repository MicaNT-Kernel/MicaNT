// ============================================================================
// MicaNT: Freestanding Bare-Metal NT Unified Object Manager (Ob), Per-Process
//         Handle Tables & Kernel Dispatcher Objects (Ke)
// (include/micant/km/executive/dispatcher_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 executive implementing
//   authentic Dave Cutler Windows NT synchronization & handle architecture:
//     - Kernel Object Header semantics with separate handleCount & pointerCount
//       (objects stay alive while handles OR kernel wait references remain)
//     - Case-insensitive named object namespace (\BaseNamedObjects\ / Global\)
//     - Strictly isolated per-process 4-byte-aligned handle tables with
//       grantedAccess enforcement, OBJ_INHERIT, OBJ_PROTECT_FROM_CLOSE, and
//       cross-process NtDuplicateObject (access narrowing & DUPLICATE_CLOSE_SOURCE)
//     - Authentic NT Kernel Dispatcher Objects:
//         * NotificationEvent (manual-reset) & SynchronizationEvent (auto-reset)
//         * Mutant (Mutex) with owner PID, recursive acquire depth, non-owner
//           rejection (STATUS_MUTANT_NOT_OWNED) & crash/exit abandonment
//           (STATUS_ABANDONED_WAIT_0 = 0x80)
//         * Semaphore with atomic count/max enforcement (STATUS_SEMAPHORE_LIMIT_EXCEEDED)
//         * Waitable Timer driven by live hardware HPET / 100 Hz LAPIC ticks
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/km/executive/ob_baremetal.hpp"
#include "micant/km/executive/mm_baremetal.hpp"
#include "micant/km/executive/srm_baremetal.hpp"
#include "micant/km/executive/ipc_baremetal.hpp"

namespace micant::km::ob_sync {

class BareMetalDispatcherManager {
public:
    static constexpr size_t   MAX_OBJECTS          = 512;
    static constexpr size_t   MAX_PROC_TABLES      = 64;
    static constexpr size_t   L0_INLINE_HANDLES    = 32;
    static constexpr size_t   L1_ENTRIES_PER_PAGE  = 256; // 256 * 16 B == 4096 B (1 PFN frame)
    static constexpr size_t   MAX_L1_PAGES         = 16;  // Up to 16 * 256 = 4,096 L1 slots
    static constexpr size_t   HANDLES_PER_PROC     = L0_INLINE_HANDLES + (MAX_L1_PAGES * L1_ENTRIES_PER_PAGE); // 4,128!
    static constexpr size_t   MAX_ADDR_WAITERS     = 64;
    static constexpr size_t   MAX_SECURITY_DESCS   = 64;
    static constexpr size_t   MAX_OB_CALLBACKS     = 8;
    static constexpr uint32_t MAX_SYMLINK_HOPS     = 8;
    static constexpr uint32_t NUM_OBJECT_TYPES     = 6;

private:
    struct KernelSyncObject {
        bool                            inUse{false};
        bool                            permanent{false};
        int16_t                         sdSlot{-1}; // Optional per-object MicaSecurityDescriptor pool slot
        micant::abi::MicaDispatcherType type{micant::abi::MicaDispatcherType::Unknown};
        uint32_t                        sessionId{0};
        char                            name[64]{};
        char                            fullPath[128]{};
        char                            symlinkTarget[128]{};
        uint32_t                        handleCount{0};
        uint32_t                        pointerCount{0}; // handleCount + active wait-block refs + (permanent ? 1 : 0)
        int32_t                         signalState{0};  // Event/Sem/Timer: >0 signaled; Mutant: 1=free, <=0 owned (depth=1-signalState)
        uint32_t                        ownerPid{0};     // Mutant owning PID
        uint32_t                        ownerTid{0};     // Mutant owning TID (true intra-process multi-thread exclusion!)
        int32_t                         maximumCount{1}; // Semaphore max count
        bool                            abandoned{false};
        bool                            pipDonated{false};
        bool                            timerActive{false};
        uint64_t                        dueTickMs{0};
        uint32_t                        periodMs{0};
        uint32_t                        apWaiterCount{0}; // Active AP threads blocked on this object (for deterministic PulseEvent)
        uint64_t                        pulseGen{0};
    };

    struct ObSdSlot {
        bool                                inUse{false};
        micant::abi::MicaSecurityDescriptor sd{};
    };

    struct ObCallbackSlot {
        bool                                    inUse{false};
        uint32_t                                handleId{0};
        micant::abi::MicaObCallbackRegistration reg{};
    };

    struct AddressWaitEntry {
        bool              inUse{false};
        uint32_t          ownerPid{0};
        uint32_t          waiterTid{0};
        uint64_t          addressVa{0};
        uint64_t          seq{0};
        volatile uint32_t woken{0};
    };

    struct HandleEntry {
        bool     inUse{false};
        uint32_t objectIdx{0};
        uint32_t grantedAccess{0};
        uint32_t attributes{0}; // MICA_OBJ_INHERIT | MICA_OBJ_PROTECT_FROM_CLOSE
    };
    static_assert(sizeof(HandleEntry) == 16, "HandleEntry must be 16 bytes for exact 256/page L1 packing");

    struct ProcessHandleTable {
        bool        inUse{false};
        uint32_t    ownerPid{0};
        HandleEntry entries[L0_INLINE_HANDLES]{};
        uint64_t    l1PagesPhys[MAX_L1_PAGES]{};
        uint32_t    l1PageActiveCount[MAX_L1_PAGES]{};
    };

    KernelSyncObject   m_objects[MAX_OBJECTS]{};
    ProcessHandleTable m_tables[MAX_PROC_TABLES]{};
    AddressWaitEntry   m_addrWaiters[MAX_ADDR_WAITERS]{};
    ObSdSlot           m_sdPool[MAX_SECURITY_DESCS]{};
    ObCallbackSlot     m_obCallbacks[MAX_OB_CALLBACKS]{};
    volatile uint32_t  m_lock{0};
    volatile uint32_t  m_addrLock{0};
    uint64_t           m_nextAddrSeq{1};
    uint32_t           m_nextObCbId{1};

    // Telemetry counters
    uint32_t m_activeObjects{0};
    uint32_t m_activeHandles{0};
    uint32_t m_activeAddressWaiters{0};
    uint32_t m_activeL1HandlePages{0};
    uint32_t m_peakL1HandlePages{0};
    uint32_t m_activeSecurityDescriptors{0};
    uint32_t m_activeObCallbacks{0};
    uint32_t m_typePeakObjects[NUM_OBJECT_TYPES]{};
    uint32_t m_typePeakHandles[NUM_OBJECT_TYPES]{};
    uint64_t m_totalCreated{0};
    uint64_t m_totalDestroyed{0};
    uint64_t m_totalHandlesOpened{0};
    uint64_t m_totalHandlesClosed{0};
    uint64_t m_totalDuplicated{0};
    uint64_t m_totalInherited{0};
    uint64_t m_totalWaitBlocks{0};
    uint64_t m_totalWaitWakeups{0};
    uint64_t m_totalTimeouts{0};
    uint64_t m_totalAbandoned{0};
    uint64_t m_totalTimerFires{0};
    uint64_t m_totalPulseEvents{0};
    uint64_t m_totalSignalAndWaits{0};
    uint64_t m_totalAddressWaits{0};
    uint64_t m_totalAddressWakes{0};
    uint64_t m_totalAddressWakeSingles{0};
    uint64_t m_totalAddressWakeAlls{0};
    uint64_t m_totalSymlinkResolves{0};
    uint64_t m_totalHandleCompares{0};
    uint64_t m_totalMakePermanent{0};
    uint64_t m_totalMakeTemporary{0};
    uint64_t m_totalL1PagesAllocated{0};
    uint64_t m_totalL1PagesFreed{0};
    uint64_t m_totalAclSets{0};
    uint64_t m_totalAclChecks{0};
    uint64_t m_totalAclDenials{0};
    uint64_t m_totalObPreOpCalls{0};
    uint64_t m_totalObPostOpCalls{0};
    uint64_t m_totalObAccessStrips{0};

    using PipDonateFn  = void (*)(uint32_t ownerPid, uint32_t ownerTid, uint32_t waiterPid, uint32_t waiterTid) noexcept;
    using PipRestoreFn = void (*)(uint32_t ownerPid, uint32_t ownerTid) noexcept;
    PipDonateFn  m_pipDonateFn{nullptr};
    PipRestoreFn m_pipRestoreFn{nullptr};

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

    uint64_t lockAddrIrqSave() noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_addrLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockAddrIrqRestore(uint64_t flags) noexcept {
        __atomic_store_n(&m_addrLock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static void copyStrSafe(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    static size_t strLenSafe(const char* s) noexcept {
        if (!s) return 0;
        size_t n = 0;
        while (s[n]) ++n;
        return n;
    }

    static void canonicalizeNtPath(char* dst, size_t cap, const char* raw) noexcept {
        if (!dst || cap == 0) return;
        dst[0] = '\0';
        if (!raw || raw[0] == '\0') return;
        size_t j = 0;
        for (size_t i = 0; raw[i] && j + 1 < cap; ++i) {
            char c = (raw[i] == '/') ? '\\' : raw[i];
            if (c == '\\' && j > 0 && dst[j - 1] == '\\') continue;
            dst[j++] = c;
        }
        while (j > 1 && dst[j - 1] == '\\') --j;
        dst[j] = '\0';
    }

    static void buildCanonicalFullPathForSession(
        char* outFullPath,
        size_t cap,
        const char* rawName,
        const char* normName,
        uint32_t sessionId
    ) noexcept {
        if (!outFullPath || cap == 0) return;
        outFullPath[0] = '\0';
        if (!rawName || rawName[0] == '\0') return;
        if (rawName[0] == '\\' || rawName[0] == '/') {
            canonicalizeNtPath(outFullPath, cap, rawName);
            return;
        }
        if (!normName || normName[0] == '\0') return;

        bool forceGlobal = startsWithIgnoreCase(rawName, "Global\\");
        size_t j = 0;
        if (!forceGlobal && sessionId > 0u) {
            static constexpr const char* kSessPre = "\\Sessions\\";
            static constexpr const char* kSessMid = "\\BaseNamedObjects\\";
            for (size_t i = 0; kSessPre[i] && j + 1 < cap; ++i) outFullPath[j++] = kSessPre[i];
            char digits[12]{};
            int d = 0;
            uint32_t v = sessionId;
            while (v > 0u && d < 10) { digits[d++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
            while (d > 0 && j + 1 < cap) outFullPath[j++] = digits[--d];
            for (size_t i = 0; kSessMid[i] && j + 1 < cap; ++i) outFullPath[j++] = kSessMid[i];
        } else {
            static constexpr const char* kPrefix = "\\BaseNamedObjects\\";
            for (size_t i = 0; kPrefix[i] && j + 1 < cap; ++i) outFullPath[j++] = kPrefix[i];
        }
        for (size_t i = 0; normName[i] && j + 1 < cap; ++i) outFullPath[j++] = normName[i];
        outFullPath[j] = '\0';
    }

    static bool isVirtualSessionDirectory(const char* path) noexcept {
        if (!path || path[0] != '\\') return false;
        if (equalIgnoreCase(path, "\\Sessions")) return true;
        if (!startsWithIgnoreCase(path, "\\Sessions\\")) return false;
        const char* p = path + 10;
        if (*p < '0' || *p > '9') return false;
        while (*p >= '0' && *p <= '9') ++p;
        if (*p == '\0') return true;
        return equalIgnoreCase(p, "\\BaseNamedObjects");
    }

    static void extractLeafName(const char* fullPath, char* outLeaf, size_t cap) noexcept {
        if (!outLeaf || cap == 0) return;
        outLeaf[0] = '\0';
        if (!fullPath || fullPath[0] == '\0') return;
        const char* last = fullPath;
        for (const char* p = fullPath; *p; ++p) {
            if (*p == '\\') last = p + 1;
        }
        copyStrSafe(outLeaf, cap, (*last != '\0') ? last : fullPath);
    }

    static bool extractParentPath(const char* fullPath, char* outParent, size_t cap) noexcept {
        if (!fullPath || fullPath[0] != '\\' || !outParent || cap < 2) return false;
        size_t len = strLenSafe(fullPath);
        if (len <= 1) return false; // Root has no parent
        size_t lastSlash = 0;
        for (size_t i = 0; i < len; ++i) {
            if (fullPath[i] == '\\') lastSlash = i;
        }
        if (lastSlash == 0) {
            outParent[0] = '\\';
            outParent[1] = '\0';
            return true;
        }
        size_t copyLen = (lastSlash < cap - 1) ? lastSlash : (cap - 1);
        for (size_t i = 0; i < copyLen; ++i) outParent[i] = fullPath[i];
        outParent[copyLen] = '\0';
        return true;
    }

    static bool extractDirectChildName(const char* dirPath, const char* candidatePath, char* outChild, size_t cap) noexcept {
        if (!dirPath || !candidatePath || dirPath[0] != '\\' || candidatePath[0] != '\\') return false;
        if (equalIgnoreCase(dirPath, "\\")) {
            if (candidatePath[1] == '\0') return false;
            for (const char* p = candidatePath + 1; *p; ++p) {
                if (*p == '\\') return false;
            }
            copyStrSafe(outChild, cap, candidatePath + 1);
            return true;
        }
        size_t dLen = strLenSafe(dirPath);
        if (!startsWithIgnoreCase(candidatePath, dirPath)) return false;
        if (candidatePath[dLen] != '\\' || candidatePath[dLen + 1] == '\0') return false;
        const char* rem = candidatePath + dLen + 1;
        for (const char* p = rem; *p; ++p) {
            if (*p == '\\') return false;
        }
        copyStrSafe(outChild, cap, rem);
        return true;
    }

    static int objectTypeSlot(micant::abi::MicaDispatcherType t) noexcept {
        switch (t) {
            case micant::abi::MicaDispatcherType::EventNotification:
            case micant::abi::MicaDispatcherType::EventSynchronization: return 0;
            case micant::abi::MicaDispatcherType::Mutant:               return 1;
            case micant::abi::MicaDispatcherType::Semaphore:            return 2;
            case micant::abi::MicaDispatcherType::TimerNotification:
            case micant::abi::MicaDispatcherType::TimerSynchronization: return 3;
            case micant::abi::MicaDispatcherType::Directory:            return 4;
            case micant::abi::MicaDispatcherType::SymbolicLink:         return 5;
            default:                                                    return -1;
        }
    }

    static const char* objectTypeNameForSlot(uint32_t slot) noexcept {
        switch (slot) {
            case 0: return "Event";
            case 1: return "Mutant";
            case 2: return "Semaphore";
            case 3: return "Timer";
            case 4: return "Directory";
            case 5: return "SymbolicLink";
            default: return "Unknown";
        }
    }

    static uint32_t validAccessMaskForSlot(uint32_t slot) noexcept {
        switch (slot) {
            case 0: return micant::abi::MICA_EVENT_ALL_ACCESS;
            case 1: return micant::abi::MICA_MUTANT_ALL_ACCESS;
            case 2: return micant::abi::MICA_SEMAPHORE_ALL_ACCESS;
            case 3: return micant::abi::MICA_TIMER_ALL_ACCESS;
            case 4: return micant::abi::MICA_DIRECTORY_ALL_ACCESS;
            case 5: return micant::abi::MICA_SYMBOLIC_LINK_ALL_ACCESS;
            default: return 0u;
        }
    }

    static const char* bootObjectTypeName(micant::km::ob_baremetal::ObjectType t) noexcept {
        using OT = micant::km::ob_baremetal::ObjectType;
        switch (t) {
            case OT::Directory:    return "Directory";
            case OT::SymbolicLink: return "SymbolicLink";
            case OT::Device:       return "Device";
            case OT::Driver:       return "Driver";
            case OT::File:         return "File";
            case OT::Process:      return "Process";
            case OT::Thread:       return "Thread";
            case OT::Section:      return "Section";
            case OT::Event:        return "Event";
            default:               return "Unknown";
        }
    }

    void updateTypePeaksLocked(micant::abi::MicaDispatcherType t) noexcept {
        int slot = objectTypeSlot(t);
        if (slot < 0) return;
        uint32_t curObjs = 0, curHandles = 0;
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (m_objects[i].inUse && objectTypeSlot(m_objects[i].type) == slot) {
                curObjs++;
                curHandles += m_objects[i].handleCount;
            }
        }
        if (curObjs > m_typePeakObjects[slot]) m_typePeakObjects[slot] = curObjs;
        if (curHandles > m_typePeakHandles[slot]) m_typePeakHandles[slot] = curHandles;
    }

    int findObjectByFullPathLocked(const char* fullPath) const noexcept {
        if (!fullPath || fullPath[0] == '\0') return -1;
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (m_objects[i].inUse && m_objects[i].fullPath[0] != '\0' &&
                equalIgnoreCase(m_objects[i].fullPath, fullPath)) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    bool directoryExistsLocked(const char* dirPath) const noexcept {
        if (!dirPath || dirPath[0] != '\\') return false;
        if (isVirtualSessionDirectory(dirPath)) return true;
        int dyn = findObjectByFullPathLocked(dirPath);
        if (dyn >= 0 && m_objects[dyn].type == micant::abi::MicaDispatcherType::Directory) {
            return true;
        }
        micant::km::ob_baremetal::ObjectHeader hdr{};
        if (micant::km::ob_baremetal::BareMetalObjectManager::get().lookupSnapshot(dirPath, hdr, nullptr, 0)) {
            return hdr.type == micant::km::ob_baremetal::ObjectType::Directory;
        }
        return false;
    }

    static char toLowerAscii(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    }

    static bool equalIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLowerAscii(*a++) != toLowerAscii(*b++)) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static bool startsWithIgnoreCase(const char* s, const char* prefix) noexcept {
        if (!s || !prefix) return false;
        while (*prefix) {
            if (*s == '\0' || toLowerAscii(*s++) != toLowerAscii(*prefix++)) return false;
        }
        return true;
    }

    static void normalizeObjectName(char* dst, size_t cap, const char* raw) noexcept {
        if (!dst || cap == 0) return;
        dst[0] = '\0';
        if (!raw || raw[0] == '\0') return;
        const char* p = raw;
        if (startsWithIgnoreCase(p, "\\BaseNamedObjects\\")) {
            p += 18;
        } else if (startsWithIgnoreCase(p, "Global\\")) {
            p += 7;
        } else if (startsWithIgnoreCase(p, "Local\\")) {
            p += 6;
        }
        size_t i = 0;
        while (p[i] && i + 1 < cap) {
            dst[i] = p[i];
            ++i;
        }
        dst[i] = '\0';
    }

    static bool isEventType(micant::abi::MicaDispatcherType t) noexcept {
        return t == micant::abi::MicaDispatcherType::EventNotification ||
               t == micant::abi::MicaDispatcherType::EventSynchronization;
    }

    static bool isTimerType(micant::abi::MicaDispatcherType t) noexcept {
        return t == micant::abi::MicaDispatcherType::TimerNotification ||
               t == micant::abi::MicaDispatcherType::TimerSynchronization;
    }

    static bool matchesExpectedKind(micant::abi::MicaDispatcherType t, uint32_t expectedKind) noexcept {
        switch (expectedKind) {
            case 1: return isEventType(t);
            case 2: return t == micant::abi::MicaDispatcherType::Mutant;
            case 3: return t == micant::abi::MicaDispatcherType::Semaphore;
            case 4: return isTimerType(t);
            default: return true;
        }
    }

    int findObjectByNameLocked(const char* normName) const noexcept {
        if (!normName || normName[0] == '\0') return -1;
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (m_objects[i].inUse && m_objects[i].name[0] != '\0' &&
                equalIgnoreCase(m_objects[i].name, normName)) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    int allocObjectLocked() noexcept {
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (!m_objects[i].inUse) {
                m_objects[i] = KernelSyncObject{};
                m_objects[i].inUse = true;
                m_activeObjects++;
                m_totalCreated++;
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    void maybeDestroyObjectLocked(uint32_t objIdx) noexcept {
        if (objIdx >= MAX_OBJECTS) return;
        auto& obj = m_objects[objIdx];
        if (!obj.inUse) return;
        if (obj.handleCount == 0 && obj.pointerCount == 0 && !obj.permanent) {
            if (obj.sdSlot >= 0 && static_cast<size_t>(obj.sdSlot) < MAX_SECURITY_DESCS) {
                if (m_sdPool[obj.sdSlot].inUse) {
                    m_sdPool[obj.sdSlot] = ObSdSlot{};
                    if (m_activeSecurityDescriptors > 0u) m_activeSecurityDescriptors--;
                }
            }
            obj = KernelSyncObject{};
            if (m_activeObjects > 0) m_activeObjects--;
            m_totalDestroyed++;
        }
    }

    int findProcTableLocked(uint32_t pid) const noexcept {
        if (pid == 0) return -1;
        for (size_t i = 0; i < MAX_PROC_TABLES; ++i) {
            if (m_tables[i].inUse && m_tables[i].ownerPid == pid) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    int getOrCreateProcTableLocked(uint32_t pid) noexcept {
        int existing = findProcTableLocked(pid);
        if (existing >= 0) return existing;
        if (pid == 0) return -1;
        for (size_t i = 0; i < MAX_PROC_TABLES; ++i) {
            if (!m_tables[i].inUse) {
                m_tables[i] = ProcessHandleTable{};
                m_tables[i].inUse = true;
                m_tables[i].ownerPid = pid;
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    static uint64_t encodeHandle(size_t slotIdx) noexcept {
        return micant::abi::MICA_OB_HANDLE_TAG | static_cast<uint64_t>((slotIdx + 1) * 4);
    }

    static int decodeHandleSlot(uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_OB_HANDLE_TAG) return -1;
        uint64_t low = handle & 0x00FFFFFFULL;
        if (low < 4 || (low & 3ULL) != 0) return -1;
        size_t slot = static_cast<size_t>((low / 4) - 1);
        if (slot >= HANDLES_PER_PROC) return -1;
        return static_cast<int>(slot);
    }

    HandleEntry* getSlotEntryPtrLocked(ProcessHandleTable& tbl, size_t slot) noexcept {
        if (slot < L0_INLINE_HANDLES) {
            return &tbl.entries[slot];
        }
        size_t rem   = slot - L0_INLINE_HANDLES;
        size_t pgIdx = rem / L1_ENTRIES_PER_PAGE;
        size_t off   = rem % L1_ENTRIES_PER_PAGE;
        if (pgIdx >= MAX_L1_PAGES || tbl.l1PagesPhys[pgIdx] == 0ULL) return nullptr;
        auto* arr = reinterpret_cast<HandleEntry*>(tbl.l1PagesPhys[pgIdx]);
        return &arr[off];
    }

    HandleEntry* ensureSlotEntryPtrLocked(ProcessHandleTable& tbl, size_t slot) noexcept {
        if (slot < L0_INLINE_HANDLES) {
            return &tbl.entries[slot];
        }
        size_t rem   = slot - L0_INLINE_HANDLES;
        size_t pgIdx = rem / L1_ENTRIES_PER_PAGE;
        size_t off   = rem % L1_ENTRIES_PER_PAGE;
        if (pgIdx >= MAX_L1_PAGES) return nullptr;
        if (tbl.l1PagesPhys[pgIdx] == 0ULL) {
            uint64_t phys = micant::km::mm_baremetal::BareMetalPfnAllocator::get().allocatePage();
            if (phys == 0ULL) return nullptr;
            tbl.l1PagesPhys[pgIdx]       = phys;
            tbl.l1PageActiveCount[pgIdx] = 0u;
            m_activeL1HandlePages++;
            if (m_activeL1HandlePages > m_peakL1HandlePages) m_peakL1HandlePages = m_activeL1HandlePages;
            m_totalL1PagesAllocated++;
        }
        auto* arr = reinterpret_cast<HandleEntry*>(tbl.l1PagesPhys[pgIdx]);
        return &arr[off];
    }

    void closeSlotInTableLocked(ProcessHandleTable& tbl, size_t slot) noexcept {
        HandleEntry* ent = getSlotEntryPtrLocked(tbl, slot);
        if (!ent || !ent->inUse) return;
        *ent = HandleEntry{};
        if (slot >= L0_INLINE_HANDLES) {
            size_t pgIdx = (slot - L0_INLINE_HANDLES) / L1_ENTRIES_PER_PAGE;
            if (pgIdx < MAX_L1_PAGES && tbl.l1PagesPhys[pgIdx] != 0ULL) {
                if (tbl.l1PageActiveCount[pgIdx] > 0u) tbl.l1PageActiveCount[pgIdx]--;
                if (tbl.l1PageActiveCount[pgIdx] == 0u) {
                    micant::km::mm_baremetal::BareMetalPfnAllocator::get().freePage(tbl.l1PagesPhys[pgIdx]);
                    tbl.l1PagesPhys[pgIdx] = 0ULL;
                    if (m_activeL1HandlePages > 0u) m_activeL1HandlePages--;
                    m_totalL1PagesFreed++;
                }
            }
        }
    }

    void freeAllL1PagesForTableLocked(ProcessHandleTable& tbl) noexcept {
        for (size_t p = 0; p < MAX_L1_PAGES; ++p) {
            if (tbl.l1PagesPhys[p] != 0ULL) {
                micant::km::mm_baremetal::BareMetalPfnAllocator::get().freePage(tbl.l1PagesPhys[p]);
                tbl.l1PagesPhys[p]       = 0ULL;
                tbl.l1PageActiveCount[p] = 0u;
                if (m_activeL1HandlePages > 0u) m_activeL1HandlePages--;
                m_totalL1PagesFreed++;
            }
        }
    }

    uint64_t openHandleInTableLocked(
        int tableIdx,
        uint32_t objIdx,
        uint32_t access,
        uint32_t attrs,
        int preferredSlot = -1
    ) noexcept {
        if (tableIdx < 0 || static_cast<size_t>(tableIdx) >= MAX_PROC_TABLES || objIdx >= MAX_OBJECTS) {
            return 0;
        }
        auto& tbl = m_tables[tableIdx];
        int chosen = -1;
        HandleEntry* chosenEnt = nullptr;

        if (preferredSlot >= 0 && static_cast<size_t>(preferredSlot) < HANDLES_PER_PROC) {
            HandleEntry* pref = ensureSlotEntryPtrLocked(tbl, static_cast<size_t>(preferredSlot));
            if (pref && !pref->inUse) {
                chosen    = preferredSlot;
                chosenEnt = pref;
            }
        }
        if (chosen < 0) {
            // 1. Fast L0 inline table (slots 0..31 -> zero PFN allocation!)
            for (size_t s = 0; s < L0_INLINE_HANDLES; ++s) {
                if (!tbl.entries[s].inUse) {
                    chosen    = static_cast<int>(s);
                    chosenEnt = &tbl.entries[s];
                    break;
                }
            }
        }
        if (chosen < 0) {
            // 2. Scan already-allocated L1 expansion pages
            for (size_t p = 0; p < MAX_L1_PAGES && chosen < 0; ++p) {
                if (tbl.l1PagesPhys[p] == 0ULL || tbl.l1PageActiveCount[p] >= L1_ENTRIES_PER_PAGE) continue;
                auto* arr = reinterpret_cast<HandleEntry*>(tbl.l1PagesPhys[p]);
                for (size_t off = 0; off < L1_ENTRIES_PER_PAGE; ++off) {
                    if (!arr[off].inUse) {
                        chosen    = static_cast<int>(L0_INLINE_HANDLES + (p * L1_ENTRIES_PER_PAGE) + off);
                        chosenEnt = &arr[off];
                        break;
                    }
                }
            }
        }
        if (chosen < 0) {
            // 3. Dynamically expand L1 table by allocating a fresh 4 KiB PFN page (256 new handle slots!)
            for (size_t p = 0; p < MAX_L1_PAGES; ++p) {
                if (tbl.l1PagesPhys[p] == 0ULL) {
                    size_t baseSlot = L0_INLINE_HANDLES + (p * L1_ENTRIES_PER_PAGE);
                    HandleEntry* firstEnt = ensureSlotEntryPtrLocked(tbl, baseSlot);
                    if (firstEnt) {
                        chosen    = static_cast<int>(baseSlot);
                        chosenEnt = firstEnt;
                    }
                    break;
                }
            }
        }
        if (chosen < 0 || !chosenEnt) return 0;

        chosenEnt->inUse         = true;
        chosenEnt->objectIdx     = objIdx;
        chosenEnt->grantedAccess = access;
        chosenEnt->attributes    = attrs & (micant::abi::MICA_OBJ_INHERIT | micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE);
        if (static_cast<size_t>(chosen) >= L0_INLINE_HANDLES) {
            size_t pgIdx = (static_cast<size_t>(chosen) - L0_INLINE_HANDLES) / L1_ENTRIES_PER_PAGE;
            tbl.l1PageActiveCount[pgIdx]++;
        }

        m_objects[objIdx].handleCount++;
        m_objects[objIdx].pointerCount++;
        m_activeHandles++;
        m_totalHandlesOpened++;
        updateTypePeaksLocked(m_objects[objIdx].type);
        return encodeHandle(static_cast<size_t>(chosen));
    }

    HandleEntry* resolveHandleLocked(uint32_t pid, uint64_t handle) noexcept {
        int slot = decodeHandleSlot(handle);
        if (slot < 0) return nullptr;
        int tblIdx = findProcTableLocked(pid);
        if (tblIdx < 0) return nullptr;
        HandleEntry* ent = getSlotEntryPtrLocked(m_tables[tblIdx], static_cast<size_t>(slot));
        if (!ent || !ent->inUse || ent->objectIdx >= MAX_OBJECTS || !m_objects[ent->objectIdx].inUse) {
            return nullptr;
        }
        return ent;
    }

    // --- Milestone 50: ObRegisterCallbacks Altitude-Sorted Pre/Post Dispatcher (Called OUTSIDE m_lock!) ---
    void runObPreOpCallbacks(
        uint32_t operation,
        micant::abi::MicaDispatcherType objType,
        uint32_t callerPid,
        const char* objName,
        uint32_t& inOutAccess
    ) noexcept {
        if (__atomic_load_n(&m_activeObCallbacks, __ATOMIC_ACQUIRE) == 0u) return;

        micant::abi::MicaObCallbackRegistration snap[MAX_OB_CALLBACKS]{};
        size_t count = 0;
        uint32_t typeBit = (1u << static_cast<uint32_t>(objType));

        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_OB_CALLBACKS; ++i) {
            if (!m_obCallbacks[i].inUse) continue;
            const auto& r = m_obCallbacks[i].reg;
            if ((r.operations & operation) == 0u) continue;
            if (r.objectTypeMask != 0u && (r.objectTypeMask & typeBit) == 0u) continue;
            if (!r.preOperation) continue;
            snap[count++] = r;
        }
        unlockIrqRestore(flags);

        // Sort descending by altitude (highest altitude executes first — authentic NT Ob rule!)
        for (size_t i = 0; i < count; ++i) {
            for (size_t j = i + 1; j < count; ++j) {
                if (snap[j].altitude > snap[i].altitude) {
                    auto tmp = snap[i];
                    snap[i] = snap[j];
                    snap[j] = tmp;
                }
            }
        }

        uint32_t origAccess = inOutAccess;
        for (size_t i = 0; i < count; ++i) {
            micant::abi::MicaObPreOpInfo info{};
            info.operation             = operation;
            info.objectType            = static_cast<uint32_t>(objType);
            info.callerPid             = callerPid;
            info.originalDesiredAccess = origAccess;
            info.desiredAccess         = inOutAccess;
            info.objectName            = objName;
            (void)snap[i].preOperation(snap[i].registrationContext, &info);
            // Security invariant: Pre-Op may narrow access rights, NEVER escalate!
            uint32_t narrowed = info.desiredAccess & inOutAccess;
            __atomic_fetch_add(&m_totalObPreOpCalls, 1ULL, __ATOMIC_RELAXED);
            if (narrowed != inOutAccess) {
                __atomic_fetch_add(&m_totalObAccessStrips, 1ULL, __ATOMIC_RELAXED);
                inOutAccess = narrowed;
            }
        }
    }

    void runObPostOpCallbacks(
        uint32_t operation,
        micant::abi::MicaDispatcherType objType,
        uint32_t callerPid,
        const char* objName,
        uint32_t grantedAccess,
        uint32_t status
    ) noexcept {
        if (__atomic_load_n(&m_activeObCallbacks, __ATOMIC_ACQUIRE) == 0u) return;

        micant::abi::MicaObCallbackRegistration snap[MAX_OB_CALLBACKS]{};
        size_t count = 0;
        uint32_t typeBit = (1u << static_cast<uint32_t>(objType));

        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_OB_CALLBACKS; ++i) {
            if (!m_obCallbacks[i].inUse) continue;
            const auto& r = m_obCallbacks[i].reg;
            if ((r.operations & operation) == 0u) continue;
            if (r.objectTypeMask != 0u && (r.objectTypeMask & typeBit) == 0u) continue;
            if (!r.postOperation) continue;
            snap[count++] = r;
        }
        unlockIrqRestore(flags);

        for (size_t i = 0; i < count; ++i) {
            for (size_t j = i + 1; j < count; ++j) {
                if (snap[j].altitude > snap[i].altitude) {
                    auto tmp = snap[i];
                    snap[i] = snap[j];
                    snap[j] = tmp;
                }
            }
        }

        for (size_t i = 0; i < count; ++i) {
            micant::abi::MicaObPostOpInfo info{};
            info.operation     = operation;
            info.objectType    = static_cast<uint32_t>(objType);
            info.callerPid     = callerPid;
            info.grantedAccess = grantedAccess;
            info.status        = status;
            info.objectName    = objName;
            snap[i].postOperation(snap[i].registrationContext, &info);
            __atomic_fetch_add(&m_totalObPostOpCalls, 1ULL, __ATOMIC_RELAXED);
        }
    }

    // --- Milestone 50: Per-Object Security Descriptor Check (Unlocks m_lock while calling SeAccessCheck!) ---
    uint32_t checkObjectAclWhileLocked(
        uint64_t& irqFlags,
        uint32_t callerPid,
        uint32_t objIdx,
        uint32_t desiredAccess
    ) noexcept {
        if (objIdx >= MAX_OBJECTS || !m_objects[objIdx].inUse) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        int16_t sdSlot = m_objects[objIdx].sdSlot;
        if (sdSlot < 0 || static_cast<size_t>(sdSlot) >= MAX_SECURITY_DESCS || !m_sdPool[sdSlot].inUse) {
            return micant::abi::MICA_STATUS_SUCCESS;
        }
        micant::abi::MicaSecurityDescriptor sdCopy = m_sdPool[sdSlot].sd;
        m_objects[objIdx].pointerCount++; // Pin across unlocked SRM check
        unlockIrqRestore(irqFlags);

        uint32_t granted = 0u;
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().seAccessCheckForProcess(
            callerPid, sdCopy, desiredAccess, &granted);

        irqFlags = lockIrqSave();
        if (m_objects[objIdx].inUse && m_objects[objIdx].pointerCount > 0u) {
            m_objects[objIdx].pointerCount--;
        }
        m_totalAclChecks++;
        if (st != micant::abi::MICA_STATUS_SUCCESS) {
            m_totalAclDenials++;
            maybeDestroyObjectLocked(objIdx);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    bool isSignaledForLocked(const KernelSyncObject& obj, uint32_t waiterTid) const noexcept {
        if (!obj.inUse) return false;
        switch (obj.type) {
            case micant::abi::MicaDispatcherType::EventNotification:
            case micant::abi::MicaDispatcherType::EventSynchronization:
            case micant::abi::MicaDispatcherType::Semaphore:
            case micant::abi::MicaDispatcherType::TimerNotification:
            case micant::abi::MicaDispatcherType::TimerSynchronization:
                return obj.signalState > 0;
            case micant::abi::MicaDispatcherType::Mutant:
                return (obj.signalState > 0) || (obj.ownerTid == waiterTid && waiterTid != 0);
            default:
                return false;
        }
    }

    void satisfyObjectLocked(KernelSyncObject& obj, uint32_t waiterPid, uint32_t waiterTid, bool& outAbandoned) noexcept {
        outAbandoned = false;
        switch (obj.type) {
            case micant::abi::MicaDispatcherType::EventNotification:
            case micant::abi::MicaDispatcherType::TimerNotification:
                // Manual-reset: stays signaled until explicitly reset
                break;
            case micant::abi::MicaDispatcherType::EventSynchronization:
            case micant::abi::MicaDispatcherType::TimerSynchronization:
                // Auto-reset: single waiter wakes and clears signal state
                obj.signalState = 0;
                break;
            case micant::abi::MicaDispatcherType::Semaphore:
                if (obj.signalState > 0) obj.signalState--;
                break;
            case micant::abi::MicaDispatcherType::Mutant:
                if (obj.signalState > 0) {
                    obj.ownerPid = waiterPid;
                    obj.ownerTid = waiterTid;
                    obj.signalState = 0; // Recursion depth = 1
                    outAbandoned = obj.abandoned;
                    obj.abandoned = false;
                } else if (obj.ownerTid == waiterTid && waiterTid != 0) {
                    // Recursive acquisition by same owning thread
                    obj.signalState--;
                }
                break;
            default:
                break;
        }
    }

public:
    static BareMetalDispatcherManager& get() noexcept {
        static BareMetalDispatcherManager instance;
        return instance;
    }

    void initialize() noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_PROC_TABLES; ++i) {
            if (m_tables[i].inUse) freeAllL1PagesForTableLocked(m_tables[i]);
            m_tables[i] = ProcessHandleTable{};
        }
        for (size_t i = 0; i < MAX_OBJECTS; ++i) m_objects[i] = KernelSyncObject{};
        for (size_t i = 0; i < MAX_ADDR_WAITERS; ++i) m_addrWaiters[i] = AddressWaitEntry{};
        for (size_t i = 0; i < MAX_SECURITY_DESCS; ++i) m_sdPool[i] = ObSdSlot{};
        for (size_t i = 0; i < MAX_OB_CALLBACKS; ++i) m_obCallbacks[i] = ObCallbackSlot{};
        for (size_t i = 0; i < NUM_OBJECT_TYPES; ++i) {
            m_typePeakObjects[i] = 0;
            m_typePeakHandles[i] = 0;
        }
        m_activeObjects             = 0;
        m_activeHandles             = 0;
        m_activeAddressWaiters      = 0;
        m_activeL1HandlePages       = 0;
        m_peakL1HandlePages         = 0;
        m_activeSecurityDescriptors = 0;
        m_activeObCallbacks         = 0;
        m_nextAddrSeq               = 1;
        m_nextObCbId                = 1;
        m_totalCreated              = 0;
        m_totalDestroyed            = 0;
        m_totalHandlesOpened        = 0;
        m_totalHandlesClosed        = 0;
        m_totalDuplicated           = 0;
        m_totalInherited            = 0;
        m_totalWaitBlocks           = 0;
        m_totalWaitWakeups          = 0;
        m_totalTimeouts             = 0;
        m_totalAbandoned            = 0;
        m_totalTimerFires           = 0;
        m_totalPulseEvents          = 0;
        m_totalSignalAndWaits       = 0;
        m_totalAddressWaits         = 0;
        m_totalAddressWakes         = 0;
        m_totalSymlinkResolves      = 0;
        m_totalHandleCompares       = 0;
        m_totalMakePermanent        = 0;
        m_totalMakeTemporary        = 0;
        m_totalL1PagesAllocated     = 0;
        m_totalL1PagesFreed         = 0;
        m_totalAclSets              = 0;
        m_totalAclChecks            = 0;
        m_totalAclDenials           = 0;
        m_totalObPreOpCalls         = 0;
        m_totalObPostOpCalls        = 0;
        m_totalObAccessStrips       = 0;
        unlockIrqRestore(flags);
    }

    [[nodiscard]] bool isObHandle(uint64_t h) const noexcept {
        return (h & 0xFF000000ULL) == micant::abi::MICA_OB_HANDLE_TAG;
    }

    void noteWaitBlock() noexcept { __atomic_fetch_add(&m_totalWaitBlocks, 1ULL, __ATOMIC_RELAXED); }
    void noteWaitWakeup() noexcept { __atomic_fetch_add(&m_totalWaitWakeups, 1ULL, __ATOMIC_RELAXED); }
    void noteTimeout() noexcept { __atomic_fetch_add(&m_totalTimeouts, 1ULL, __ATOMIC_RELAXED); }

    uint32_t createEvent(
        uint32_t callerPid,
        const char* rawName,
        uint32_t desiredAccess,
        uint32_t eventType,
        uint32_t initialState,
        uint32_t handleAttrs,
        uint64_t& outHandle,
        uint32_t callerSessionId = 0
    ) noexcept {
        outHandle = 0;
        char norm[64]{};
        char fullPath[128]{};
        normalizeObjectName(norm, sizeof(norm), rawName);
        buildCanonicalFullPathForSession(fullPath, sizeof(fullPath), rawName, norm, callerSessionId);
        if (desiredAccess == 0) desiredAccess = micant::abi::MICA_EVENT_ALL_ACCESS;

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        if (fullPath[0] != '\0') {
            int existing = findObjectByFullPathLocked(fullPath);
            if (existing >= 0) {
                if (!isEventType(m_objects[existing].type)) {
                    unlockIrqRestore(flags);
                    return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
                }
                uint32_t aclSt = checkObjectAclWhileLocked(flags, callerPid, static_cast<uint32_t>(existing), desiredAccess);
                if (aclSt != micant::abi::MICA_STATUS_SUCCESS) {
                    unlockIrqRestore(flags);
                    return aclSt;
                }
                auto exType = m_objects[existing].type;
                m_objects[existing].pointerCount++;
                unlockIrqRestore(flags);
                uint32_t filteredAccess = desiredAccess;
                runObPreOpCallbacks(micant::abi::MICA_OB_OPERATION_HANDLE_CREATE, exType, callerPid, fullPath, filteredAccess);
                flags = lockIrqSave();
                if (m_objects[existing].pointerCount > 0u) m_objects[existing].pointerCount--;
                tblIdx = getOrCreateProcTableLocked(callerPid);
                uint64_t h = (tblIdx >= 0 && m_objects[existing].inUse)
                    ? openHandleInTableLocked(tblIdx, static_cast<uint32_t>(existing), filteredAccess, handleAttrs)
                    : 0ULL;
                maybeDestroyObjectLocked(static_cast<uint32_t>(existing));
                unlockIrqRestore(flags);
                uint32_t st = (h != 0) ? micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS : micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
                runObPostOpCallbacks(micant::abi::MICA_OB_OPERATION_HANDLE_CREATE, exType, callerPid, fullPath, filteredAccess, st);
                if (h == 0) return st;
                outHandle = h;
                return st;
            }
        }

        int objIdx = allocObjectLocked();
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& obj = m_objects[objIdx];
        obj.type = (eventType == 0)
            ? micant::abi::MicaDispatcherType::EventNotification
            : micant::abi::MicaDispatcherType::EventSynchronization;
        obj.sessionId = callerSessionId;
        std::memcpy(obj.name, norm, sizeof(obj.name));
        copyStrSafe(obj.fullPath, sizeof(obj.fullPath), fullPath);
        obj.signalState = initialState ? 1 : 0;
        if ((handleAttrs & micant::abi::MICA_OBJ_PERMANENT) != 0) {
            obj.permanent = true;
            obj.pointerCount++;
            m_totalMakePermanent++;
        }

        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), desiredAccess, handleAttrs);
        if (h == 0) {
            if (obj.permanent) { obj.permanent = false; if (obj.pointerCount > 0) obj.pointerCount--; }
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t createMutant(
        uint32_t callerPid,
        const char* rawName,
        uint32_t desiredAccess,
        uint32_t initialOwner,
        uint32_t handleAttrs,
        uint64_t& outHandle,
        uint32_t callerTid = 0,
        uint32_t callerSessionId = 0
    ) noexcept {
        outHandle = 0;
        uint32_t effTid = callerTid ? callerTid : callerPid;
        char norm[64]{};
        char fullPath[128]{};
        normalizeObjectName(norm, sizeof(norm), rawName);
        buildCanonicalFullPathForSession(fullPath, sizeof(fullPath), rawName, norm, callerSessionId);
        if (desiredAccess == 0) desiredAccess = micant::abi::MICA_MUTANT_ALL_ACCESS;

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        if (fullPath[0] != '\0') {
            int existing = findObjectByFullPathLocked(fullPath);
            if (existing >= 0) {
                if (m_objects[existing].type != micant::abi::MicaDispatcherType::Mutant) {
                    unlockIrqRestore(flags);
                    return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
                }
                uint32_t aclSt = checkObjectAclWhileLocked(flags, callerPid, static_cast<uint32_t>(existing), desiredAccess);
                if (aclSt != micant::abi::MICA_STATUS_SUCCESS) {
                    unlockIrqRestore(flags);
                    return aclSt;
                }
                uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(existing), desiredAccess, handleAttrs);
                unlockIrqRestore(flags);
                if (h == 0) return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
                outHandle = h;
                return micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS;
            }
        }

        int objIdx = allocObjectLocked();
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& obj = m_objects[objIdx];
        obj.type = micant::abi::MicaDispatcherType::Mutant;
        obj.sessionId = callerSessionId;
        std::memcpy(obj.name, norm, sizeof(obj.name));
        copyStrSafe(obj.fullPath, sizeof(obj.fullPath), fullPath);
        if (initialOwner) {
            obj.signalState = 0; // Owned, recursion = 1
            obj.ownerPid    = callerPid;
            obj.ownerTid    = effTid;
        } else {
            obj.signalState = 1; // Free / signaled
            obj.ownerPid    = 0;
            obj.ownerTid    = 0;
        }
        obj.abandoned = false;
        if ((handleAttrs & micant::abi::MICA_OBJ_PERMANENT) != 0) {
            obj.permanent = true;
            obj.pointerCount++;
            m_totalMakePermanent++;
        }

        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), desiredAccess, handleAttrs);
        if (h == 0) {
            if (obj.permanent) { obj.permanent = false; if (obj.pointerCount > 0) obj.pointerCount--; }
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t createSemaphore(
        uint32_t callerPid,
        const char* rawName,
        uint32_t desiredAccess,
        int32_t initialCount,
        int32_t maximumCount,
        uint32_t handleAttrs,
        uint64_t& outHandle,
        uint32_t callerSessionId = 0
    ) noexcept {
        outHandle = 0;
        if (maximumCount <= 0 || initialCount < 0 || initialCount > maximumCount) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        char norm[64]{};
        char fullPath[128]{};
        normalizeObjectName(norm, sizeof(norm), rawName);
        buildCanonicalFullPathForSession(fullPath, sizeof(fullPath), rawName, norm, callerSessionId);
        if (desiredAccess == 0) desiredAccess = micant::abi::MICA_SEMAPHORE_ALL_ACCESS;

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        if (fullPath[0] != '\0') {
            int existing = findObjectByFullPathLocked(fullPath);
            if (existing >= 0) {
                if (m_objects[existing].type != micant::abi::MicaDispatcherType::Semaphore) {
                    unlockIrqRestore(flags);
                    return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
                }
                uint32_t aclSt = checkObjectAclWhileLocked(flags, callerPid, static_cast<uint32_t>(existing), desiredAccess);
                if (aclSt != micant::abi::MICA_STATUS_SUCCESS) {
                    unlockIrqRestore(flags);
                    return aclSt;
                }
                uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(existing), desiredAccess, handleAttrs);
                unlockIrqRestore(flags);
                if (h == 0) return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
                outHandle = h;
                return micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS;
            }
        }

        int objIdx = allocObjectLocked();
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& obj = m_objects[objIdx];
        obj.type         = micant::abi::MicaDispatcherType::Semaphore;
        obj.sessionId    = callerSessionId;
        std::memcpy(obj.name, norm, sizeof(obj.name));
        copyStrSafe(obj.fullPath, sizeof(obj.fullPath), fullPath);
        obj.signalState  = initialCount;
        obj.maximumCount = maximumCount;
        if ((handleAttrs & micant::abi::MICA_OBJ_PERMANENT) != 0) {
            obj.permanent = true;
            obj.pointerCount++;
            m_totalMakePermanent++;
        }

        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), desiredAccess, handleAttrs);
        if (h == 0) {
            if (obj.permanent) { obj.permanent = false; if (obj.pointerCount > 0) obj.pointerCount--; }
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t createTimer(
        uint32_t callerPid,
        const char* rawName,
        uint32_t desiredAccess,
        uint32_t timerType,
        uint32_t handleAttrs,
        uint64_t& outHandle,
        uint32_t callerSessionId = 0
    ) noexcept {
        outHandle = 0;
        char norm[64]{};
        char fullPath[128]{};
        normalizeObjectName(norm, sizeof(norm), rawName);
        buildCanonicalFullPathForSession(fullPath, sizeof(fullPath), rawName, norm, callerSessionId);
        if (desiredAccess == 0) desiredAccess = micant::abi::MICA_TIMER_ALL_ACCESS;

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        if (fullPath[0] != '\0') {
            int existing = findObjectByFullPathLocked(fullPath);
            if (existing >= 0) {
                if (!isTimerType(m_objects[existing].type)) {
                    unlockIrqRestore(flags);
                    return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
                }
                uint32_t aclSt = checkObjectAclWhileLocked(flags, callerPid, static_cast<uint32_t>(existing), desiredAccess);
                if (aclSt != micant::abi::MICA_STATUS_SUCCESS) {
                    unlockIrqRestore(flags);
                    return aclSt;
                }
                uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(existing), desiredAccess, handleAttrs);
                unlockIrqRestore(flags);
                if (h == 0) return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
                outHandle = h;
                return micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS;
            }
        }

        int objIdx = allocObjectLocked();
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& obj = m_objects[objIdx];
        obj.type = (timerType == 0)
            ? micant::abi::MicaDispatcherType::TimerNotification
            : micant::abi::MicaDispatcherType::TimerSynchronization;
        obj.sessionId = callerSessionId;
        std::memcpy(obj.name, norm, sizeof(obj.name));
        copyStrSafe(obj.fullPath, sizeof(obj.fullPath), fullPath);
        obj.signalState = 0;
        obj.timerActive = false;
        if ((handleAttrs & micant::abi::MICA_OBJ_PERMANENT) != 0) {
            obj.permanent = true;
            obj.pointerCount++;
            m_totalMakePermanent++;
        }

        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), desiredAccess, handleAttrs);
        if (h == 0) {
            if (obj.permanent) { obj.permanent = false; if (obj.pointerCount > 0) obj.pointerCount--; }
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t openNamedObject(
        uint32_t callerPid,
        const char* rawName,
        uint32_t desiredAccess,
        uint32_t expectedKind,
        uint32_t handleAttrs,
        uint64_t& outHandle,
        uint32_t callerSessionId = 0
    ) noexcept {
        outHandle = 0;
        char norm[64]{};
        char fullPath[128]{};
        normalizeObjectName(norm, sizeof(norm), rawName);
        buildCanonicalFullPathForSession(fullPath, sizeof(fullPath), rawName, norm, callerSessionId);
        if (fullPath[0] == '\0') return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;

        uint64_t flags = lockIrqSave();
        int objIdx = findObjectByFullPathLocked(fullPath);
        if (objIdx < 0 && callerSessionId == 0u && norm[0] != '\0') {
            objIdx = findObjectByNameLocked(norm);
        }
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (!matchesExpectedKind(m_objects[objIdx].type, expectedKind)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        uint32_t effAccess = desiredAccess;
        if (effAccess == 0) effAccess = micant::abi::MICA_SYNCHRONIZE;

        // 1. Live Per-Object Security Descriptor check via Ring-0 SeAccessCheck!
        uint32_t aclSt = checkObjectAclWhileLocked(flags, callerPid, static_cast<uint32_t>(objIdx), effAccess);
        if (aclSt != micant::abi::MICA_STATUS_SUCCESS) {
            unlockIrqRestore(flags);
            return aclSt;
        }

        // 1b. Milestone 140: Live SRM LowBox / AppContainer Object Isolation Enforcement!
        {
            char lbPath[128]{};
            copyStrSafe(lbPath, sizeof(lbPath), m_objects[objIdx].fullPath);
            int16_t lbSdSlot = m_objects[objIdx].sdSlot;
            bool lbHasSd = (lbSdSlot >= 0 && static_cast<size_t>(lbSdSlot) < MAX_SECURITY_DESCS && m_sdPool[lbSdSlot].inUse);
            uint32_t lbSdRid = lbHasSd ? m_sdPool[lbSdSlot].sd.mandatoryIntegrityRid : micant::abi::MICA_SECURITY_MANDATORY_MEDIUM_RID;
            m_objects[objIdx].pointerCount++;
            unlockIrqRestore(flags);
            uint32_t lbSt = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().checkLowBoxObjectAccess(
                callerPid, lbPath, lbSdRid, lbHasSd
            );
            flags = lockIrqSave();
            if (m_objects[objIdx].inUse && m_objects[objIdx].pointerCount > 0u) {
                m_objects[objIdx].pointerCount--;
            }
            if (lbSt != micant::abi::MICA_STATUS_SUCCESS) {
                maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
                unlockIrqRestore(flags);
                return lbSt;
            }
            if (!m_objects[objIdx].inUse) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
            }
        }

        // 2. Live Ring-0 ObRegisterCallbacks Pre-Op filtering (outside m_lock!)
        auto objType = m_objects[objIdx].type;
        char objPathCopy[128]{};
        copyStrSafe(objPathCopy, sizeof(objPathCopy), m_objects[objIdx].fullPath);
        m_objects[objIdx].pointerCount++;
        unlockIrqRestore(flags);

        uint32_t filteredAccess = effAccess;
        runObPreOpCallbacks(micant::abi::MICA_OB_OPERATION_HANDLE_CREATE, objType, callerPid, objPathCopy, filteredAccess);

        flags = lockIrqSave();
        if (m_objects[objIdx].pointerCount > 0u) m_objects[objIdx].pointerCount--;
        if (!m_objects[objIdx].inUse) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), filteredAccess, handleAttrs);
        maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
        unlockIrqRestore(flags);

        uint32_t st = (h != 0) ? micant::abi::MICA_STATUS_SUCCESS : micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        runObPostOpCallbacks(micant::abi::MICA_OB_OPERATION_HANDLE_CREATE, objType, callerPid, objPathCopy, filteredAccess, st);
        if (h == 0) return st;
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t setEvent(uint32_t callerPid, uint64_t handle, int32_t& outPrevState, uint32_t& outObjIdx) noexcept {
        outPrevState = 0;
        outObjIdx = ~0u;
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->grantedAccess & micant::abi::MICA_EVENT_MODIFY_STATE) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (!isEventType(obj.type)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        outPrevState = obj.signalState;
        obj.signalState = 1;
        outObjIdx = ent->objectIdx;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t resetEvent(uint32_t callerPid, uint64_t handle, int32_t& outPrevState) noexcept {
        outPrevState = 0;
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->grantedAccess & micant::abi::MICA_EVENT_MODIFY_STATE) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (!isEventType(obj.type)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        outPrevState = obj.signalState;
        obj.signalState = 0;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t releaseMutant(
        uint32_t callerPid,
        uint64_t handle,
        int32_t& outPrevCount,
        bool& outBecameSignaled,
        uint32_t& outObjIdx,
        uint32_t callerTid = 0
    ) noexcept {
        outPrevCount = 0;
        outBecameSignaled = false;
        outObjIdx = ~0u;
        uint32_t effTid = callerTid ? callerTid : callerPid;
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (obj.type != micant::abi::MicaDispatcherType::Mutant) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        if (obj.signalState > 0 || obj.ownerTid != effTid) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_MUTANT_NOT_OWNED;
        }
        outPrevCount = obj.signalState;
        obj.signalState++;
        uint32_t pipRestorePid = 0u, pipRestoreTid = 0u;
        if (obj.signalState == 1) {
            if (obj.pipDonated) {
                pipRestorePid  = obj.ownerPid;
                pipRestoreTid  = obj.ownerTid;
                obj.pipDonated = false;
            }
            obj.ownerPid = 0;
            obj.ownerTid = 0;
            obj.abandoned = false;
            outBecameSignaled = true;
            outObjIdx = ent->objectIdx;
        }
        PipRestoreFn restoreFn = m_pipRestoreFn;
        unlockIrqRestore(flags);
        if (pipRestorePid != 0u && restoreFn) {
            restoreFn(pipRestorePid, pipRestoreTid);
        }
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t releaseSemaphore(
        uint32_t callerPid,
        uint64_t handle,
        int32_t releaseCount,
        int32_t& outPrevCount,
        uint32_t& outObjIdx
    ) noexcept {
        outPrevCount = 0;
        outObjIdx = ~0u;
        if (releaseCount <= 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;

        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->grantedAccess & micant::abi::MICA_SEMAPHORE_MODIFY_STATE) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (obj.type != micant::abi::MicaDispatcherType::Semaphore) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        if (static_cast<int64_t>(obj.signalState) + static_cast<int64_t>(releaseCount) >
            static_cast<int64_t>(obj.maximumCount)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_SEMAPHORE_LIMIT_EXCEEDED;
        }
        outPrevCount = obj.signalState;
        obj.signalState += releaseCount;
        outObjIdx = ent->objectIdx;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t setTimer(
        uint32_t callerPid,
        uint64_t handle,
        uint64_t nowMs,
        uint64_t dueTimeMs,
        uint32_t periodMs,
        uint32_t& outPrevState,
        bool& outFiredImmediately,
        uint32_t& outObjIdx
    ) noexcept {
        outPrevState = 0;
        outFiredImmediately = false;
        outObjIdx = ~0u;
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->grantedAccess & micant::abi::MICA_TIMER_MODIFY_STATE) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (!isTimerType(obj.type)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        outPrevState = (obj.signalState > 0) ? 1u : 0u;
        obj.periodMs = periodMs;
        if (dueTimeMs == 0) {
            obj.signalState = 1;
            obj.timerActive = (periodMs > 0);
            obj.dueTickMs   = nowMs + periodMs;
            outFiredImmediately = true;
            outObjIdx = ent->objectIdx;
            m_totalTimerFires++;
        } else {
            obj.signalState = 0;
            obj.timerActive = true;
            obj.dueTickMs   = nowMs + dueTimeMs;
        }
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t cancelTimer(uint32_t callerPid, uint64_t handle, uint32_t& outCurrentState) noexcept {
        outCurrentState = 0;
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->grantedAccess & micant::abi::MICA_TIMER_MODIFY_STATE) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (!isTimerType(obj.type)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        outCurrentState = (obj.signalState > 0) ? 1u : 0u;
        obj.timerActive = false;
        obj.periodMs    = 0;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t closeHandle(uint32_t callerPid, uint64_t handle) noexcept {
        int slot = decodeHandleSlot(handle);
        if (slot < 0) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        uint64_t flags = lockIrqSave();
        int tblIdx = findProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        auto& tbl = m_tables[tblIdx];
        HandleEntry* ent = getSlotEntryPtrLocked(tbl, static_cast<size_t>(slot));
        if (!ent || !ent->inUse || ent->objectIdx >= MAX_OBJECTS || !m_objects[ent->objectIdx].inUse) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->attributes & micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE) != 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_HANDLE_NOT_CLOSABLE;
        }
        uint32_t objIdx = ent->objectIdx;
        closeSlotInTableLocked(tbl, static_cast<size_t>(slot));
        if (m_activeHandles > 0) m_activeHandles--;
        m_totalHandlesClosed++;
        auto& obj = m_objects[objIdx];
        if (obj.handleCount > 0) obj.handleCount--;
        if (obj.pointerCount > 0) obj.pointerCount--;
        maybeDestroyObjectLocked(objIdx);
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t duplicateObject(
        uint32_t callerPid,
        uint32_t srcPid,
        uint64_t srcHandle,
        uint32_t dstPid,
        uint32_t desiredAccess,
        uint32_t handleAttrs,
        uint32_t options,
        uint64_t& outDstHandle
    ) noexcept {
        outDstHandle = 0;
        uint32_t effSrcPid = (srcPid == 0 || srcPid == ~0u) ? callerPid : srcPid;
        uint32_t effDstPid = (dstPid == 0 || dstPid == ~0u) ? callerPid : dstPid;
        int srcSlot = decodeHandleSlot(srcHandle);
        if (srcSlot < 0) return micant::abi::MICA_STATUS_INVALID_HANDLE;

        uint64_t flags = lockIrqSave();
        int srcTblIdx = findProcTableLocked(effSrcPid);
        if (srcTblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        HandleEntry* srcEnt = getSlotEntryPtrLocked(m_tables[srcTblIdx], static_cast<size_t>(srcSlot));
        if (!srcEnt || !srcEnt->inUse || srcEnt->objectIdx >= MAX_OBJECTS || !m_objects[srcEnt->objectIdx].inUse) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }

        uint32_t granted = srcEnt->grantedAccess;
        if ((options & micant::abi::MICA_DUPLICATE_SAME_ACCESS) == 0 && desiredAccess != 0) {
            // Security enforcement: NtDuplicateObject can narrow rights, never escalate!
            if ((desiredAccess & ~srcEnt->grantedAccess) != 0) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_ACCESS_DENIED;
            }
            granted = desiredAccess;
        }

        uint32_t objIdx = srcEnt->objectIdx;
        auto objType = m_objects[objIdx].type;
        char objPathCopy[128]{};
        copyStrSafe(objPathCopy, sizeof(objPathCopy), m_objects[objIdx].fullPath);
        bool canCloseSrc = ((options & micant::abi::MICA_DUPLICATE_CLOSE_SOURCE) != 0 &&
                            (srcEnt->attributes & micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE) == 0);
        m_objects[objIdx].pointerCount++; // Pin across unlocked ObRegisterCallbacks
        unlockIrqRestore(flags);

        uint32_t filteredAccess = granted;
        runObPreOpCallbacks(micant::abi::MICA_OB_OPERATION_HANDLE_DUPLICATE, objType, callerPid, objPathCopy, filteredAccess);

        flags = lockIrqSave();
        if (m_objects[objIdx].pointerCount > 0u) m_objects[objIdx].pointerCount--;
        if (!m_objects[objIdx].inUse) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        int dstTblIdx = getOrCreateProcTableLocked(effDstPid);
        if (dstTblIdx < 0) {
            maybeDestroyObjectLocked(objIdx);
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        uint64_t newH = openHandleInTableLocked(dstTblIdx, objIdx, filteredAccess, handleAttrs);
        if (newH == 0) {
            maybeDestroyObjectLocked(objIdx);
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        m_totalDuplicated++;

        if (canCloseSrc) {
            int curSrcTbl = findProcTableLocked(effSrcPid);
            if (curSrcTbl >= 0) {
                HandleEntry* curSrcEnt = getSlotEntryPtrLocked(m_tables[curSrcTbl], static_cast<size_t>(srcSlot));
                if (curSrcEnt && curSrcEnt->inUse && curSrcEnt->objectIdx == objIdx) {
                    closeSlotInTableLocked(m_tables[curSrcTbl], static_cast<size_t>(srcSlot));
                    if (m_activeHandles > 0) m_activeHandles--;
                    m_totalHandlesClosed++;
                    auto& obj = m_objects[objIdx];
                    if (obj.handleCount > 0) obj.handleCount--;
                    if (obj.pointerCount > 0) obj.pointerCount--;
                }
            }
        }

        unlockIrqRestore(flags);
        runObPostOpCallbacks(
            micant::abi::MICA_OB_OPERATION_HANDLE_DUPLICATE, objType, callerPid, objPathCopy, filteredAccess, micant::abi::MICA_STATUS_SUCCESS);
        outDstHandle = newH;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t setHandleInfo(uint32_t callerPid, uint64_t handle, uint32_t mask, uint32_t flagsVal) noexcept {
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if (mask & micant::abi::MICA_HANDLE_FLAG_INHERIT) {
            if (flagsVal & micant::abi::MICA_HANDLE_FLAG_INHERIT)
                ent->attributes |= micant::abi::MICA_OBJ_INHERIT;
            else
                ent->attributes &= ~micant::abi::MICA_OBJ_INHERIT;
        }
        if (mask & micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE) {
            if (flagsVal & micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE)
                ent->attributes |= micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE;
            else
                ent->attributes &= ~micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE;
        }
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t queryObjectBasicInfo(
        uint32_t callerPid,
        uint64_t handle,
        micant::abi::MicaObjectBasicInfo& outInfo
    ) noexcept {
        outInfo = micant::abi::MicaObjectBasicInfo{};
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        const auto& obj = m_objects[ent->objectIdx];
        outInfo.objectType       = static_cast<uint32_t>(obj.type);
        outInfo.handleCount      = obj.handleCount;
        outInfo.pointerCount     = obj.pointerCount;
        outInfo.signalState      = obj.signalState;
        outInfo.ownerPid         = obj.ownerPid;
        outInfo.recursionCount   = (obj.type == micant::abi::MicaDispatcherType::Mutant && obj.signalState <= 0)
            ? static_cast<uint32_t>(1 - obj.signalState) : 0u;
        outInfo.maximumCount     = obj.maximumCount;
        outInfo.abandoned        = obj.abandoned ? 1u : 0u;
        outInfo.handleAttributes = ent->attributes;
        outInfo.grantedAccess    = ent->grantedAccess;
        std::memcpy(outInfo.name, obj.name, sizeof(outInfo.name));
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    void queryTelemetry(micant::abi::MicaObTelemetry& out) noexcept {
        uint64_t flags = lockIrqSave();
        out.activeObjects      = m_activeObjects;
        out.activeHandles      = m_activeHandles;
        out.totalCreated       = m_totalCreated;
        out.totalDestroyed     = m_totalDestroyed;
        out.totalHandlesOpened = m_totalHandlesOpened;
        out.totalHandlesClosed = m_totalHandlesClosed;
        out.totalDuplicated    = m_totalDuplicated;
        out.totalInherited     = m_totalInherited;
        out.totalWaitBlocks    = m_totalWaitBlocks;
        out.totalWaitWakeups   = m_totalWaitWakeups;
        out.totalTimeouts      = m_totalTimeouts;
        out.totalAbandoned     = m_totalAbandoned;
        out.totalTimerFires    = m_totalTimerFires;
        unlockIrqRestore(flags);
    }

    /**
     * @brief Copy all OBJ_INHERIT handles from parentPid into childPid preserving exact handle values.
     */
    size_t inheritHandlesToChild(uint32_t parentPid, uint32_t childPid) noexcept {
        if (parentPid == 0 || childPid == 0 || parentPid == childPid) return 0;
        uint64_t flags = lockIrqSave();
        int pIdx = findProcTableLocked(parentPid);
        if (pIdx < 0) {
            unlockIrqRestore(flags);
            return 0;
        }
        int cIdx = -1;
        size_t inherited = 0;
        auto inheritEntry = [&](size_t s, const HandleEntry& ent) {
            if (!ent.inUse || (ent.attributes & micant::abi::MICA_OBJ_INHERIT) == 0) return;
            if (cIdx < 0) {
                cIdx = getOrCreateProcTableLocked(childPid);
                if (cIdx < 0) return;
            }
            uint64_t h = openHandleInTableLocked(cIdx, ent.objectIdx, ent.grantedAccess, ent.attributes, static_cast<int>(s));
            if (h != 0) {
                inherited++;
                m_totalInherited++;
            }
        };
        for (size_t s = 0; s < L0_INLINE_HANDLES; ++s) {
            inheritEntry(s, m_tables[pIdx].entries[s]);
        }
        for (size_t p = 0; p < MAX_L1_PAGES; ++p) {
            if (m_tables[pIdx].l1PagesPhys[p] == 0ULL) continue;
            const auto* arr = reinterpret_cast<const HandleEntry*>(m_tables[pIdx].l1PagesPhys[p]);
            for (size_t off = 0; off < L1_ENTRIES_PER_PAGE; ++off) {
                inheritEntry(L0_INLINE_HANDLES + (p * L1_ENTRIES_PER_PAGE) + off, arr[off]);
            }
        }
        unlockIrqRestore(flags);
        return inherited;
    }

    /**
     * @brief Validate caller handles for WaitForSingleObject / WaitForMultipleObjects and pin pointerCount.
     */
    uint32_t resolveAndPinWaitObjects(
        uint32_t callerPid,
        const uint64_t* handles,
        uint32_t count,
        bool waitAll,
        uint32_t* outObjIndices
    ) noexcept {
        if (!handles || !outObjIndices || count == 0 || count > micant::abi::MICA_MAX_WAIT_OBJECTS) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        uint64_t flags = lockIrqSave();
        for (uint32_t i = 0; i < count; ++i) {
            auto* ent = resolveHandleLocked(callerPid, handles[i]);
            if (!ent) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INVALID_HANDLE;
            }
            if ((ent->grantedAccess & micant::abi::MICA_SYNCHRONIZE) == 0) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_ACCESS_DENIED;
            }
            uint32_t idx = ent->objectIdx;
            if (waitAll) {
                // Authentic NT rule: duplicate objects in WaitAll are rejected with STATUS_INVALID_PARAMETER
                for (uint32_t j = 0; j < i; ++j) {
                    if (outObjIndices[j] == idx) {
                        unlockIrqRestore(flags);
                        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
                    }
                }
            }
            outObjIndices[i] = idx;
        }
        for (uint32_t i = 0; i < count; ++i) {
            m_objects[outObjIndices[i]].pointerCount++;
        }
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    void unpinWaitObjects(const uint32_t* objIndices, uint32_t count) noexcept {
        if (!objIndices || count == 0) return;
        uint64_t flags = lockIrqSave();
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t idx = objIndices[i];
            if (idx < MAX_OBJECTS && m_objects[idx].inUse) {
                if (m_objects[idx].pointerCount > 0) m_objects[idx].pointerCount--;
                maybeDestroyObjectLocked(idx);
            }
        }
        unlockIrqRestore(flags);
    }

    /**
     * @brief Atomically test & acquire WaitAny or WaitAll over pinned object indices.
     * @return true if satisfied (outStatus = STATUS_WAIT_0+i or STATUS_ABANDONED_WAIT_0+i).
     */
    bool trySatisfyWait(
        uint32_t waiterPid,
        const uint32_t* objIndices,
        uint32_t count,
        bool waitAll,
        uint32_t& outStatus,
        uint32_t waiterTid = 0,
        bool allowPipDonate = true
    ) noexcept {
        outStatus = micant::abi::MICA_STATUS_TIMEOUT;
        if (!objIndices || count == 0) return false;
        uint32_t effTid = waiterTid ? waiterTid : waiterPid;

        uint64_t flags = lockIrqSave();
        if (!waitAll) {
            uint32_t pipOwnerPid = 0u, pipOwnerTid = 0u;
            for (uint32_t i = 0; i < count; ++i) {
                uint32_t idx = objIndices[i];
                if (idx >= MAX_OBJECTS) continue;
                auto& obj = m_objects[idx];
                if (isSignaledForLocked(obj, effTid)) {
                    bool abandoned = false;
                    satisfyObjectLocked(obj, waiterPid, effTid, abandoned);
                    outStatus = (abandoned ? micant::abi::MICA_STATUS_ABANDONED_WAIT_0 : micant::abi::MICA_STATUS_WAIT_0) + i;
                    unlockIrqRestore(flags);
                    return true;
                }
                // Milestone 141: Live Priority Inheritance Protocol (PIP) on contended Mutant!
                // Never invoke m_pipDonateFn when called from inside scheduler MCS lock (allowPipDonate=false)!
                if (allowPipDonate &&
                    obj.type == micant::abi::MicaDispatcherType::Mutant &&
                    obj.signalState <= 0 && obj.ownerPid != 0u && obj.ownerTid != effTid && pipOwnerPid == 0u) {
                    pipOwnerPid    = obj.ownerPid;
                    pipOwnerTid    = obj.ownerTid;
                    obj.pipDonated = true;
                }
            }
            PipDonateFn donateFn = allowPipDonate ? m_pipDonateFn : nullptr;
            unlockIrqRestore(flags);
            if (pipOwnerPid != 0u && donateFn) {
                donateFn(pipOwnerPid, pipOwnerTid, waiterPid, effTid);
            }
            return false;
        }

        // WaitAll: every object must be signaled simultaneously before acquiring ANY of them
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t idx = objIndices[i];
            if (idx >= MAX_OBJECTS || !isSignaledForLocked(m_objects[idx], effTid)) {
                unlockIrqRestore(flags);
                return false;
            }
        }
        bool anyAbandoned = false;
        for (uint32_t i = 0; i < count; ++i) {
            bool ab = false;
            satisfyObjectLocked(m_objects[objIndices[i]], waiterPid, effTid, ab);
            if (ab) anyAbandoned = true;
        }
        outStatus = anyAbandoned ? micant::abi::MICA_STATUS_ABANDONED_WAIT_0 : micant::abi::MICA_STATUS_WAIT_0;
        unlockIrqRestore(flags);
        return true;
    }

    /**
     * @brief Poll all armed Waitable Timers against current hardware ms clock.
     * @return Number of timers that fired (their object indices written to outFiredObjIds).
     */
    size_t pollTimers(uint64_t nowMs, uint32_t* outFiredObjIds, size_t maxFired) noexcept {
        size_t fired = 0;
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            auto& obj = m_objects[i];
            if (!obj.inUse || !obj.timerActive || !isTimerType(obj.type)) continue;
            if (nowMs >= obj.dueTickMs) {
                obj.signalState = 1;
                if (obj.periodMs > 0) {
                    obj.dueTickMs = nowMs + obj.periodMs;
                } else {
                    obj.timerActive = false;
                }
                m_totalTimerFires++;
                if (outFiredObjIds && fired < maxFired) {
                    outFiredObjIds[fired] = static_cast<uint32_t>(i);
                }
                fired++;
            }
        }
        unlockIrqRestore(flags);
        return fired;
    }

    [[nodiscard]] bool hasAnyArmedTimer() noexcept {
        uint64_t flags = lockIrqSave();
        bool any = false;
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (m_objects[i].inUse && m_objects[i].timerActive) {
                any = true;
                break;
            }
        }
        unlockIrqRestore(flags);
        return any;
    }

    /**
     * @brief Abandon any Mutexes still owned by a terminating thread (NtTerminateThread 0x5B).
     */
    size_t abandonMutantsForThread(uint32_t dyingTid, uint32_t* outAbandonedObjIds = nullptr, size_t maxAbandoned = 0) noexcept {
        if (dyingTid == 0) return 0;
        size_t abandonedCount = 0;
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            auto& obj = m_objects[i];
            if (obj.inUse && obj.type == micant::abi::MicaDispatcherType::Mutant &&
                obj.signalState <= 0 && obj.ownerTid == dyingTid) {
                obj.ownerPid    = 0;
                obj.ownerTid    = 0;
                obj.signalState = 1;
                obj.abandoned   = true;
                obj.pipDonated  = false;
                m_totalAbandoned++;
                if (outAbandonedObjIds && abandonedCount < maxAbandoned) {
                    outAbandonedObjIds[abandonedCount] = static_cast<uint32_t>(i);
                }
                abandonedCount++;
            }
        }
        unlockIrqRestore(flags);
        return abandonedCount;
    }

    /**
     * @brief Authentic NT process exit / crash cleanup:
     *   1. Abandon every Mutant owned by dyingPid (signalState=1, abandoned=true, ownerPid=0)
     *   2. Force-close every handle in dyingPid's handle table (ignoring OBJ_PROTECT_FROM_CLOSE)
     *   3. Reclaim every object whose handleCount == 0 && pointerCount == 0
     * @return Count of abandoned mutants (written to outAbandonedObjIds so scheduler wakes waiters!)
     */
    size_t cleanupProcessObjects(uint32_t dyingPid, uint32_t* outAbandonedObjIds, size_t maxAbandoned) noexcept {
        if (dyingPid == 0) return 0;
        size_t abandonedCount = 0;
        uint64_t flags = lockIrqSave();

        // Phase 1: Abandon any Mutexes still owned by dyingPid
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            auto& obj = m_objects[i];
            if (obj.inUse && obj.type == micant::abi::MicaDispatcherType::Mutant &&
                obj.signalState <= 0 && obj.ownerPid == dyingPid) {
                obj.ownerPid    = 0;
                obj.ownerTid    = 0;
                obj.signalState = 1;
                obj.abandoned   = true;
                obj.pipDonated  = false;
                m_totalAbandoned++;
                if (outAbandonedObjIds && abandonedCount < maxAbandoned) {
                    outAbandonedObjIds[abandonedCount] = static_cast<uint32_t>(i);
                }
                abandonedCount++;
            }
        }

        // Phase 2: Force-close every open handle in dyingPid's L0 + L1 dynamic handle tables
        int tblIdx = findProcTableLocked(dyingPid);
        if (tblIdx >= 0) {
            auto& tbl = m_tables[tblIdx];
            auto forceClose = [&](HandleEntry& ent) {
                if (!ent.inUse) return;
                uint32_t objIdx = ent.objectIdx;
                ent = HandleEntry{};
                if (m_activeHandles > 0) m_activeHandles--;
                m_totalHandlesClosed++;
                if (objIdx < MAX_OBJECTS && m_objects[objIdx].inUse) {
                    auto& obj = m_objects[objIdx];
                    if (obj.handleCount > 0) obj.handleCount--;
                    if (obj.pointerCount > 0) obj.pointerCount--;
                    maybeDestroyObjectLocked(objIdx);
                }
            };
            for (size_t s = 0; s < L0_INLINE_HANDLES; ++s) {
                forceClose(tbl.entries[s]);
            }
            for (size_t p = 0; p < MAX_L1_PAGES; ++p) {
                if (tbl.l1PagesPhys[p] == 0ULL) continue;
                auto* arr = reinterpret_cast<HandleEntry*>(tbl.l1PagesPhys[p]);
                for (size_t off = 0; off < L1_ENTRIES_PER_PAGE; ++off) {
                    forceClose(arr[off]);
                }
            }
            freeAllL1PagesForTableLocked(tbl);
            tbl = ProcessHandleTable{};
        }

        unlockIrqRestore(flags);

        // Phase 3: Clean up any address waiters belonging to dyingPid
        uint64_t af = lockAddrIrqSave();
        for (size_t i = 0; i < MAX_ADDR_WAITERS; ++i) {
            if (m_addrWaiters[i].inUse && m_addrWaiters[i].ownerPid == dyingPid) {
                m_addrWaiters[i] = AddressWaitEntry{};
                if (m_activeAddressWaiters > 0) m_activeAddressWaiters--;
            }
        }
        unlockAddrIrqRestore(af);
        return abandonedCount;
    }

    // ========================================================================
    // Milestone 49: Full NT Object Namespace (Directory & SymbolicLink),
    // OBJECT_TYPE Introspection, Permanence, Handle Identity, PulseEvent,
    // Atomic SignalObjectAndWait, and SMP WaitOnAddress / WakeByAddress
    // ========================================================================

    uint32_t createDirectoryObject(
        uint32_t callerPid,
        const char* rawPath,
        uint32_t desiredAccess,
        uint32_t handleAttrs,
        uint64_t& outHandle
    ) noexcept {
        outHandle = 0;
        if (!rawPath || (rawPath[0] != '\\' && rawPath[0] != '/')) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        char canon[128]{};
        canonicalizeNtPath(canon, sizeof(canon), rawPath);
        if (desiredAccess == 0) desiredAccess = micant::abi::MICA_DIRECTORY_ALL_ACCESS;

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        int existing = findObjectByFullPathLocked(canon);
        if (existing >= 0) {
            if (m_objects[existing].type != micant::abi::MicaDispatcherType::Directory) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
            }
            uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(existing), desiredAccess, handleAttrs);
            unlockIrqRestore(flags);
            if (h == 0) return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            outHandle = h;
            return micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS;
        }

        // Verify parent directory exists (unless creating a boot directory proxy)
        char parentPath[128]{};
        if (extractParentPath(canon, parentPath, sizeof(parentPath))) {
            if (!directoryExistsLocked(parentPath)) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_PATH_NOT_FOUND;
            }
        }

        // Check static boot namespace collision
        micant::km::ob_baremetal::ObjectHeader bootHdr{};
        bool inBoot = micant::km::ob_baremetal::BareMetalObjectManager::get().lookupSnapshot(canon, bootHdr, nullptr, 0);
        if (inBoot && bootHdr.type != micant::km::ob_baremetal::ObjectType::Directory) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_NAME_COLLISION;
        }

        int objIdx = allocObjectLocked();
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& obj = m_objects[objIdx];
        obj.type = micant::abi::MicaDispatcherType::Directory;
        copyStrSafe(obj.fullPath, sizeof(obj.fullPath), canon);
        extractLeafName(canon, obj.name, sizeof(obj.name));
        if ((handleAttrs & micant::abi::MICA_OBJ_PERMANENT) != 0) {
            obj.permanent = true;
            obj.pointerCount++;
            m_totalMakePermanent++;
        }

        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), desiredAccess, handleAttrs);
        if (h == 0) {
            if (obj.permanent) { obj.permanent = false; if (obj.pointerCount > 0) obj.pointerCount--; }
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return inBoot ? micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS : micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t openDirectoryObject(
        uint32_t callerPid,
        const char* rawPath,
        uint32_t desiredAccess,
        uint32_t handleAttrs,
        uint64_t& outHandle
    ) noexcept {
        outHandle = 0;
        if (!rawPath || (rawPath[0] != '\\' && rawPath[0] != '/')) {
            return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        char canon[128]{};
        canonicalizeNtPath(canon, sizeof(canon), rawPath);
        if (desiredAccess == 0) desiredAccess = micant::abi::MICA_DIRECTORY_QUERY | micant::abi::MICA_DIRECTORY_TRAVERSE;

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        int existing = findObjectByFullPathLocked(canon);
        if (existing >= 0) {
            if (m_objects[existing].type != micant::abi::MicaDispatcherType::Directory) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
            }
            uint32_t aclSt = checkObjectAclWhileLocked(flags, callerPid, static_cast<uint32_t>(existing), desiredAccess);
            if (aclSt != micant::abi::MICA_STATUS_SUCCESS) {
                unlockIrqRestore(flags);
                return aclSt;
            }
            tblIdx = getOrCreateProcTableLocked(callerPid);
            uint64_t h = (tblIdx >= 0)
                ? openHandleInTableLocked(tblIdx, static_cast<uint32_t>(existing), desiredAccess, handleAttrs)
                : 0ULL;
            unlockIrqRestore(flags);
            if (h == 0) return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            outHandle = h;
            return micant::abi::MICA_STATUS_SUCCESS;
        }

        // Fall back to canonical static boot namespace OR virtual \Sessions\<N>\BaseNamedObjects
        bool isVirtSess = isVirtualSessionDirectory(canon);
        if (!isVirtSess) {
            micant::km::ob_baremetal::ObjectHeader bootHdr{};
            if (!micant::km::ob_baremetal::BareMetalObjectManager::get().lookupSnapshot(canon, bootHdr, nullptr, 0)) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
            }
            if (bootHdr.type != micant::km::ob_baremetal::ObjectType::Directory) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
            }
        }

        int objIdx = allocObjectLocked();
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& obj = m_objects[objIdx];
        obj.type = micant::abi::MicaDispatcherType::Directory;
        copyStrSafe(obj.fullPath, sizeof(obj.fullPath), canon);
        extractLeafName(canon, obj.name, sizeof(obj.name));

        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), desiredAccess, handleAttrs);
        if (h == 0) {
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t queryDirectoryObject(
        uint32_t callerPid,
        uint64_t dirHandle,
        micant::abi::MicaDirectoryQueryResp& outResp
    ) noexcept {
        outResp = micant::abi::MicaDirectoryQueryResp{};
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, dirHandle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->grantedAccess & micant::abi::MICA_DIRECTORY_QUERY) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        const auto& dirObj = m_objects[ent->objectIdx];
        if (dirObj.type != micant::abi::MicaDispatcherType::Directory) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        char dirPath[128]{};
        copyStrSafe(dirPath, sizeof(dirPath), dirObj.fullPath);

        auto addEntry = [&](const char* childName, const char* typeName, uint32_t objType, bool isPerm) {
            for (uint32_t k = 0; k < outResp.count; ++k) {
                if (equalIgnoreCase(outResp.entries[k].name, childName)) return;
            }
            outResp.totalEntries++;
            if (outResp.count < 16u) {
                auto& dst = outResp.entries[outResp.count++];
                copyStrSafe(dst.name, sizeof(dst.name), childName);
                copyStrSafe(dst.typeName, sizeof(dst.typeName), typeName);
                dst.objectType = objType;
                dst.permanent  = isPerm ? 1u : 0u;
            }
        };

        // 1. Enumerate static boot namespace direct children
        auto& bootOb = micant::km::ob_baremetal::BareMetalObjectManager::get();
        size_t bootCount = bootOb.getObjectCount();
        for (size_t i = 0; i < bootCount; ++i) {
            micant::km::ob_baremetal::ObjectHeader hdr{};
            if (!bootOb.getObjectSnapshot(i, hdr, nullptr, 0)) continue;
            char child[64]{};
            if (extractDirectChildName(dirPath, hdr.path, child, sizeof(child))) {
                addEntry(child, bootObjectTypeName(hdr.type), static_cast<uint32_t>(hdr.type), true);
            }
        }

        // 2. Enumerate live dynamic Ob objects under this directory
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (!m_objects[i].inUse || m_objects[i].fullPath[0] == '\0') continue;
            char child[64]{};
            if (extractDirectChildName(dirPath, m_objects[i].fullPath, child, sizeof(child))) {
                int tSlot = objectTypeSlot(m_objects[i].type);
                const char* tName = (tSlot >= 0) ? objectTypeNameForSlot(static_cast<uint32_t>(tSlot)) : "Unknown";
                addEntry(child, tName, static_cast<uint32_t>(m_objects[i].type), m_objects[i].permanent);
            }
        }

        // 3. Milestone 140: Enumerate live active ALPC Connection Ports under \RPC Control!
        if (equalIgnoreCase(dirPath, "\\RPC Control")) {
            char alpcNames[16][64]{};
            uint32_t alpcCnt = micant::km::ipc_baremetal::BareMetalAlpcManager::get().enumerateConnectionPortNames(alpcNames, 16u);
            for (uint32_t i = 0; i < alpcCnt; ++i) {
                addEntry(alpcNames[i], "ALPC Port", 12u, false);
            }
        }

        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t createSymbolicLinkObject(
        uint32_t callerPid,
        const char* rawPath,
        const char* rawTarget,
        uint32_t desiredAccess,
        uint32_t handleAttrs,
        uint64_t& outHandle
    ) noexcept {
        outHandle = 0;
        if (!rawPath || !rawTarget || rawTarget[0] == '\0' ||
            (rawPath[0] != '\\' && rawPath[0] != '/')) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        char canon[128]{};
        char canonTarget[128]{};
        canonicalizeNtPath(canon, sizeof(canon), rawPath);
        canonicalizeNtPath(canonTarget, sizeof(canonTarget), rawTarget);
        if (desiredAccess == 0) desiredAccess = micant::abi::MICA_SYMBOLIC_LINK_ALL_ACCESS;

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        int existing = findObjectByFullPathLocked(canon);
        if (existing >= 0) {
            if (m_objects[existing].type != micant::abi::MicaDispatcherType::SymbolicLink) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
            }
            uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(existing), desiredAccess, handleAttrs);
            unlockIrqRestore(flags);
            if (h == 0) return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            outHandle = h;
            return micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS;
        }

        char parentPath[128]{};
        if (extractParentPath(canon, parentPath, sizeof(parentPath))) {
            if (!directoryExistsLocked(parentPath)) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_PATH_NOT_FOUND;
            }
        }

        int objIdx = allocObjectLocked();
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& obj = m_objects[objIdx];
        obj.type = micant::abi::MicaDispatcherType::SymbolicLink;
        copyStrSafe(obj.fullPath, sizeof(obj.fullPath), canon);
        extractLeafName(canon, obj.name, sizeof(obj.name));
        copyStrSafe(obj.symlinkTarget, sizeof(obj.symlinkTarget), canonTarget);
        if ((handleAttrs & micant::abi::MICA_OBJ_PERMANENT) != 0) {
            obj.permanent = true;
            obj.pointerCount++;
            m_totalMakePermanent++;
        }

        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), desiredAccess, handleAttrs);
        if (h == 0) {
            if (obj.permanent) { obj.permanent = false; if (obj.pointerCount > 0) obj.pointerCount--; }
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t openSymbolicLinkObject(
        uint32_t callerPid,
        const char* rawPath,
        uint32_t desiredAccess,
        uint32_t handleAttrs,
        uint64_t& outHandle
    ) noexcept {
        outHandle = 0;
        if (!rawPath || (rawPath[0] != '\\' && rawPath[0] != '/')) {
            return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        char canon[128]{};
        canonicalizeNtPath(canon, sizeof(canon), rawPath);
        if (desiredAccess == 0) desiredAccess = micant::abi::MICA_SYMBOLIC_LINK_QUERY;

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateProcTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        int existing = findObjectByFullPathLocked(canon);
        if (existing >= 0) {
            if (m_objects[existing].type != micant::abi::MicaDispatcherType::SymbolicLink) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
            }
            uint32_t aclSt = checkObjectAclWhileLocked(flags, callerPid, static_cast<uint32_t>(existing), desiredAccess);
            if (aclSt != micant::abi::MICA_STATUS_SUCCESS) {
                unlockIrqRestore(flags);
                return aclSt;
            }
            tblIdx = getOrCreateProcTableLocked(callerPid);
            uint64_t h = (tblIdx >= 0)
                ? openHandleInTableLocked(tblIdx, static_cast<uint32_t>(existing), desiredAccess, handleAttrs)
                : 0ULL;
            unlockIrqRestore(flags);
            if (h == 0) return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            outHandle = h;
            return micant::abi::MICA_STATUS_SUCCESS;
        }

        micant::km::ob_baremetal::ObjectHeader bootHdr{};
        char bootTarget[128]{};
        if (!micant::km::ob_baremetal::BareMetalObjectManager::get().lookupSnapshot(canon, bootHdr, bootTarget, sizeof(bootTarget))) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (bootHdr.type != micant::km::ob_baremetal::ObjectType::SymbolicLink) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }

        int objIdx = allocObjectLocked();
        if (objIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& obj = m_objects[objIdx];
        obj.type = micant::abi::MicaDispatcherType::SymbolicLink;
        copyStrSafe(obj.fullPath, sizeof(obj.fullPath), canon);
        extractLeafName(canon, obj.name, sizeof(obj.name));
        copyStrSafe(obj.symlinkTarget, sizeof(obj.symlinkTarget), bootTarget);

        uint64_t h = openHandleInTableLocked(tblIdx, static_cast<uint32_t>(objIdx), desiredAccess, handleAttrs);
        if (h == 0) {
            maybeDestroyObjectLocked(static_cast<uint32_t>(objIdx));
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t querySymbolicLinkObject(
        uint32_t callerPid,
        uint64_t linkHandle,
        char* outTarget,
        size_t targetCap
    ) noexcept {
        if (!outTarget || targetCap == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        outTarget[0] = '\0';
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, linkHandle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->grantedAccess & micant::abi::MICA_SYMBOLIC_LINK_QUERY) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        const auto& obj = m_objects[ent->objectIdx];
        if (obj.type != micant::abi::MicaDispatcherType::SymbolicLink) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        copyStrSafe(outTarget, targetCap, obj.symlinkTarget);
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t resolveSymbolicLinkChain(
        const char* rawPath,
        char* outResolved,
        size_t outCap,
        uint32_t& outHops
    ) noexcept {
        outHops = 0;
        if (!rawPath || !outResolved || outCap == 0 || (rawPath[0] != '\\' && rawPath[0] != '/')) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        char cur[128]{};
        canonicalizeNtPath(cur, sizeof(cur), rawPath);

        uint64_t flags = lockIrqSave();
        m_totalSymlinkResolves++;
        auto& bootOb = micant::km::ob_baremetal::BareMetalObjectManager::get();

        for (uint32_t hop = 0; hop <= MAX_SYMLINK_HOPS; ++hop) {
            bool matched = false;
            char nextPath[128]{};

            // 1. Check dynamic SymbolicLink objects (exact match or prefix followed by '\')
            for (size_t i = 0; i < MAX_OBJECTS; ++i) {
                if (!m_objects[i].inUse || m_objects[i].type != micant::abi::MicaDispatcherType::SymbolicLink) continue;
                size_t lLen = strLenSafe(m_objects[i].fullPath);
                if (lLen == 0) continue;
                if (startsWithIgnoreCase(cur, m_objects[i].fullPath) &&
                    (cur[lLen] == '\0' || cur[lLen] == '\\')) {
                    if (hop == MAX_SYMLINK_HOPS) {
                        unlockIrqRestore(flags);
                        outHops = hop;
                        return micant::abi::MICA_STATUS_TOO_MANY_LINKS;
                    }
                    copyStrSafe(nextPath, sizeof(nextPath), m_objects[i].symlinkTarget);
                    if (cur[lLen] == '\\') {
                        size_t nLen = strLenSafe(nextPath);
                        copyStrSafe(nextPath + nLen, sizeof(nextPath) - nLen, cur + lLen);
                    }
                    canonicalizeNtPath(cur, sizeof(cur), nextPath);
                    outHops++;
                    matched = true;
                    break;
                }
            }
            if (matched) continue;

            // 2. Check static boot SymbolicLink objects (\DosDevices\C: etc.)
            size_t bootCount = bootOb.getObjectCount();
            for (size_t i = 0; i < bootCount; ++i) {
                micant::km::ob_baremetal::ObjectHeader hdr{};
                char target[128]{};
                if (!bootOb.getObjectSnapshot(i, hdr, target, sizeof(target))) continue;
                if (hdr.type != micant::km::ob_baremetal::ObjectType::SymbolicLink) continue;
                size_t lLen = strLenSafe(hdr.path);
                if (lLen == 0) continue;
                if (startsWithIgnoreCase(cur, hdr.path) &&
                    (cur[lLen] == '\0' || cur[lLen] == '\\')) {
                    if (hop == MAX_SYMLINK_HOPS) {
                        unlockIrqRestore(flags);
                        outHops = hop;
                        return micant::abi::MICA_STATUS_TOO_MANY_LINKS;
                    }
                    copyStrSafe(nextPath, sizeof(nextPath), target);
                    if (cur[lLen] == '\\') {
                        size_t nLen = strLenSafe(nextPath);
                        copyStrSafe(nextPath + nLen, sizeof(nextPath) - nLen, cur + lLen);
                    }
                    canonicalizeNtPath(cur, sizeof(cur), nextPath);
                    outHops++;
                    matched = true;
                    break;
                }
            }
            if (!matched) break;
        }

        copyStrSafe(outResolved, outCap, cur);
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t setObjectPermanent(uint32_t callerPid, uint64_t handle, bool makePermanent) noexcept {
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (makePermanent) {
            if (!obj.permanent) {
                obj.permanent = true;
                obj.pointerCount++;
                m_totalMakePermanent++;
            }
        } else {
            if (obj.permanent) {
                obj.permanent = false;
                if (obj.pointerCount > 0) obj.pointerCount--;
                m_totalMakeTemporary++;
            }
        }
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t compareObjectHandles(uint32_t callerPid, uint64_t h1, uint64_t h2) noexcept {
        uint64_t flags = lockIrqSave();
        auto* e1 = resolveHandleLocked(callerPid, h1);
        auto* e2 = resolveHandleLocked(callerPid, h2);
        if (!e1 || !e2) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        m_totalHandleCompares++;
        bool same = (e1->objectIdx == e2->objectIdx);
        unlockIrqRestore(flags);
        return same ? micant::abi::MICA_STATUS_SUCCESS : micant::abi::MICA_STATUS_NOT_SAME_OBJECT;
    }

    uint32_t queryObjectNameInfo(
        uint32_t callerPid,
        uint64_t handle,
        micant::abi::MicaObjectNameInfo& outInfo
    ) noexcept {
        outInfo = micant::abi::MicaObjectNameInfo{};
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        const auto& obj = m_objects[ent->objectIdx];
        copyStrSafe(outInfo.fullPath, sizeof(outInfo.fullPath), obj.fullPath);
        outInfo.nameLength = static_cast<uint32_t>(strLenSafe(outInfo.fullPath));
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    void fillObjectTypeInfoLocked(uint32_t slot, micant::abi::MicaObjectTypeInfo& out) const noexcept {
        out = micant::abi::MicaObjectTypeInfo{};
        copyStrSafe(out.typeName, sizeof(out.typeName), objectTypeNameForSlot(slot));
        out.typeIndex             = slot + 1u;
        out.peakObjects           = m_typePeakObjects[slot];
        out.peakHandles           = m_typePeakHandles[slot];
        out.validAccessMask       = validAccessMaskForSlot(slot);
        out.poolType              = 0u; // NonPagedPool
        out.defaultNonPagedCharge = static_cast<uint32_t>(sizeof(KernelSyncObject));
        uint32_t objs = 0, handles = 0;
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (m_objects[i].inUse && objectTypeSlot(m_objects[i].type) == static_cast<int>(slot)) {
                objs++;
                handles += m_objects[i].handleCount;
            }
        }
        out.totalObjects = objs;
        out.totalHandles = handles;
    }

    uint32_t queryObjectTypeInfo(
        uint32_t callerPid,
        uint64_t handle,
        micant::abi::MicaObjectTypeInfo& outInfo
    ) noexcept {
        outInfo = micant::abi::MicaObjectTypeInfo{};
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        int slot = objectTypeSlot(m_objects[ent->objectIdx].type);
        if (slot < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        fillObjectTypeInfoLocked(static_cast<uint32_t>(slot), outInfo);
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t queryObjectTypesInfo(micant::abi::MicaObjectTypesInfo& outInfo) noexcept {
        outInfo = micant::abi::MicaObjectTypesInfo{};
        uint64_t flags = lockIrqSave();
        outInfo.numberOfTypes = NUM_OBJECT_TYPES;
        for (uint32_t s = 0; s < NUM_OBJECT_TYPES; ++s) {
            fillObjectTypeInfoLocked(s, outInfo.types[s]);
        }
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    void queryFullTelemetry(micant::abi::MicaObFullTelemetry& out) noexcept {
        out = micant::abi::MicaObFullTelemetry{};
        out.magic = 0x4F423439u; // 'OB49'
        uint64_t flags = lockIrqSave();
        out.activeObjects         = m_activeObjects;
        out.activeHandles         = m_activeHandles;
        out.registeredObjectTypes = NUM_OBJECT_TYPES;
        uint32_t dirs = 0, links = 0, perms = 0;
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (!m_objects[i].inUse) continue;
            if (m_objects[i].type == micant::abi::MicaDispatcherType::Directory) dirs++;
            if (m_objects[i].type == micant::abi::MicaDispatcherType::SymbolicLink) links++;
            if (m_objects[i].permanent) perms++;
        }
        out.activeDirectories    = dirs;
        out.activeSymlinks       = links;
        out.permanentObjects     = perms;
        out.totalPulseEvents     = m_totalPulseEvents;
        out.totalSignalAndWaits  = m_totalSignalAndWaits;
        out.totalSymlinkResolves = m_totalSymlinkResolves;
        out.totalHandleCompares  = m_totalHandleCompares;
        out.totalMakePermanent   = m_totalMakePermanent;
        out.totalMakeTemporary   = m_totalMakeTemporary;
        unlockIrqRestore(flags);

        uint64_t af = lockAddrIrqSave();
        out.activeAddressWaiters = m_activeAddressWaiters;
        out.totalAddressWaits    = m_totalAddressWaits;
        out.totalAddressWakes    = m_totalAddressWakes;
        unlockAddrIrqRestore(af);

        out.bootNamespaceEntries = static_cast<uint32_t>(
            micant::km::ob_baremetal::BareMetalObjectManager::get().getObjectCount());
    }

    // --- AP Waiter Accounting for Deterministic PulseEvent ---
    void enterApWait(const uint32_t* objIndices, uint32_t count) noexcept {
        if (!objIndices || count == 0) return;
        uint64_t flags = lockIrqSave();
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t idx = objIndices[i];
            if (idx < MAX_OBJECTS && m_objects[idx].inUse) {
                m_objects[idx].apWaiterCount++;
            }
        }
        unlockIrqRestore(flags);
    }

    void leaveApWait(const uint32_t* objIndices, uint32_t count) noexcept {
        if (!objIndices || count == 0) return;
        uint64_t flags = lockIrqSave();
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t idx = objIndices[i];
            if (idx < MAX_OBJECTS && m_objects[idx].inUse && m_objects[idx].apWaiterCount > 0) {
                m_objects[idx].apWaiterCount--;
            }
        }
        unlockIrqRestore(flags);
    }

    uint32_t pulseEventBegin(
        uint32_t callerPid,
        uint64_t handle,
        int32_t& outPrevState,
        uint32_t& outObjIdx,
        bool& outManualReset
    ) noexcept {
        outPrevState   = 0;
        outObjIdx      = ~0u;
        outManualReset = false;
        uint64_t flags = lockIrqSave();
        auto* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((ent->grantedAccess & micant::abi::MICA_EVENT_MODIFY_STATE) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (!isEventType(obj.type)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }
        outPrevState   = obj.signalState;
        outObjIdx      = ent->objectIdx;
        outManualReset = (obj.type == micant::abi::MicaDispatcherType::EventNotification);
        obj.signalState = 1;
        obj.pulseGen++;
        obj.pointerCount++; // Pin across pulse reset window
        m_totalPulseEvents++;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    void getPulseWaitState(uint32_t objIdx, int32_t& outSigState, uint32_t& outApWaiters) noexcept {
        outSigState = 0;
        outApWaiters = 0;
        uint64_t flags = lockIrqSave();
        if (objIdx < MAX_OBJECTS && m_objects[objIdx].inUse) {
            outSigState  = m_objects[objIdx].signalState;
            outApWaiters = m_objects[objIdx].apWaiterCount;
        }
        unlockIrqRestore(flags);
    }

    void pulseEventFinishReset(uint32_t objIdx) noexcept {
        uint64_t flags = lockIrqSave();
        if (objIdx < MAX_OBJECTS && m_objects[objIdx].inUse) {
            m_objects[objIdx].signalState = 0;
            if (m_objects[objIdx].pointerCount > 0) m_objects[objIdx].pointerCount--;
            maybeDestroyObjectLocked(objIdx);
        }
        unlockIrqRestore(flags);
    }

    /**
     * @brief Atomic first half of NtSignalObjectAndWait:
     *        Validates BOTH signalHandle & waitHandle upfront BEFORE mutating state,
     *        then signals signalHandle atomically under the dispatcher lock.
     */
    uint32_t signalObjectForSignalAndWait(
        uint32_t callerPid,
        uint32_t callerTid,
        uint64_t signalHandle,
        uint64_t waitHandle,
        bool& outBecameSignaled
    ) noexcept {
        outBecameSignaled = false;
        uint32_t effTid = callerTid ? callerTid : callerPid;
        uint64_t flags = lockIrqSave();

        auto* waitEnt = resolveHandleLocked(callerPid, waitHandle);
        if (!waitEnt) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if ((waitEnt->grantedAccess & micant::abi::MICA_SYNCHRONIZE) == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }

        auto* sigEnt = resolveHandleLocked(callerPid, signalHandle);
        if (!sigEnt) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        auto& sigObj = m_objects[sigEnt->objectIdx];
        if (isEventType(sigObj.type)) {
            if ((sigEnt->grantedAccess & micant::abi::MICA_EVENT_MODIFY_STATE) == 0) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_ACCESS_DENIED;
            }
            sigObj.signalState = 1;
            outBecameSignaled = true;
        } else if (sigObj.type == micant::abi::MicaDispatcherType::Mutant) {
            if (sigObj.signalState > 0 || sigObj.ownerTid != effTid) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_MUTANT_NOT_OWNED;
            }
            sigObj.signalState++;
            if (sigObj.signalState == 1) {
                sigObj.ownerPid = 0;
                sigObj.ownerTid = 0;
                sigObj.abandoned = false;
                outBecameSignaled = true;
            }
        } else if (sigObj.type == micant::abi::MicaDispatcherType::Semaphore) {
            if ((sigEnt->grantedAccess & micant::abi::MICA_SEMAPHORE_MODIFY_STATE) == 0) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_ACCESS_DENIED;
            }
            if (static_cast<int64_t>(sigObj.signalState) + 1LL > static_cast<int64_t>(sigObj.maximumCount)) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_SEMAPHORE_LIMIT_EXCEEDED;
            }
            sigObj.signalState += 1;
            outBecameSignaled = true;
        } else {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH;
        }

        m_totalSignalAndWaits++;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    // --- SMP Kernel-Assisted Address Wait / Wake (NtWaitOnAddress / NtWakeByAddress) ---
    int registerAddressWaiter(uint32_t ownerPid, uint32_t waiterTid, uint64_t addressVa) noexcept {
        uint64_t af = lockAddrIrqSave();
        int slot = -1;
        for (size_t i = 0; i < MAX_ADDR_WAITERS; ++i) {
            if (!m_addrWaiters[i].inUse) {
                m_addrWaiters[i].inUse     = true;
                m_addrWaiters[i].ownerPid  = ownerPid;
                m_addrWaiters[i].waiterTid = waiterTid;
                m_addrWaiters[i].addressVa = addressVa;
                m_addrWaiters[i].seq       = m_nextAddrSeq++;
                __atomic_store_n(&m_addrWaiters[i].woken, 0u, __ATOMIC_RELEASE);
                m_activeAddressWaiters++;
                m_totalAddressWaits++;
                slot = static_cast<int>(i);
                break;
            }
        }
        unlockAddrIrqRestore(af);
        return slot;
    }

    bool isAddressWaiterWoken(int slot) const noexcept {
        if (slot < 0 || static_cast<size_t>(slot) >= MAX_ADDR_WAITERS) return true;
        return __atomic_load_n(&m_addrWaiters[slot].woken, __ATOMIC_ACQUIRE) != 0u;
    }

    void unregisterAddressWaiter(int slot) noexcept {
        if (slot < 0 || static_cast<size_t>(slot) >= MAX_ADDR_WAITERS) return;
        uint64_t af = lockAddrIrqSave();
        if (m_addrWaiters[slot].inUse) {
            m_addrWaiters[slot] = AddressWaitEntry{};
            if (m_activeAddressWaiters > 0) m_activeAddressWaiters--;
        }
        unlockAddrIrqRestore(af);
    }

    uint32_t wakeByAddress(uint32_t ownerPid, uint64_t addressVa, bool wakeAll) noexcept {
        uint64_t af = lockAddrIrqSave();
        uint32_t wokenCount = 0;
        if (wakeAll) {
            for (size_t i = 0; i < MAX_ADDR_WAITERS; ++i) {
                auto& w = m_addrWaiters[i];
                if (w.inUse && w.ownerPid == ownerPid && w.addressVa == addressVa &&
                    __atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) == 0u) {
                    __atomic_store_n(&w.woken, 1u, __ATOMIC_RELEASE);
                    wokenCount++;
                    m_totalAddressWakes++;
                }
            }
            if (wokenCount > 0u) m_totalAddressWakeAlls++;
        } else {
            // Wake oldest waiter (FIFO by seq) for authentic NT fairness
            int bestIdx = -1;
            uint64_t bestSeq = ~0ULL;
            for (size_t i = 0; i < MAX_ADDR_WAITERS; ++i) {
                auto& w = m_addrWaiters[i];
                if (w.inUse && w.ownerPid == ownerPid && w.addressVa == addressVa &&
                    __atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) == 0u) {
                    if (w.seq < bestSeq) {
                        bestSeq = w.seq;
                        bestIdx = static_cast<int>(i);
                    }
                }
            }
            if (bestIdx >= 0) {
                __atomic_store_n(&m_addrWaiters[bestIdx].woken, 1u, __ATOMIC_RELEASE);
                wokenCount = 1u;
                m_totalAddressWakes++;
                m_totalAddressWakeSingles++;
            }
        }
        unlockAddrIrqRestore(af);
        return wokenCount;
    }

    void setPipCallbacks(PipDonateFn donateFn, PipRestoreFn restoreFn) noexcept {
        uint64_t flags = lockIrqSave();
        m_pipDonateFn  = donateFn;
        m_pipRestoreFn = restoreFn;
        unlockIrqRestore(flags);
    }

    void getAddressWakeStats(uint64_t& outSingles, uint64_t& outAlls) noexcept {
        uint64_t af = lockAddrIrqSave();
        outSingles = m_totalAddressWakeSingles;
        outAlls    = m_totalAddressWakeAlls;
        unlockAddrIrqRestore(af);
    }

    // ========================================================================
    // Milestone 50: Per-Object Security Descriptors (NtSet/QuerySecurityObject),
    // Ring-0 ObRegisterCallbacks / ObUnRegisterCallbacks, & Scale Telemetry
    // ========================================================================

    uint32_t setObjectSecurity(
        uint32_t callerPid,
        uint64_t handle,
        const micant::abi::MicaSecurityDescriptor& sd
    ) noexcept {
        uint64_t flags = lockIrqSave();
        HandleEntry* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        // Require WRITE_DAC (0x00040000) or STANDARD_RIGHTS_REQUIRED
        if ((ent->grantedAccess & micant::abi::MICA_ACCESS_WRITE_DAC) == 0u) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_ACCESS_DENIED;
        }
        auto& obj = m_objects[ent->objectIdx];
        if (obj.sdSlot < 0) {
            int freeSd = -1;
            for (size_t i = 0; i < MAX_SECURITY_DESCS; ++i) {
                if (!m_sdPool[i].inUse) {
                    freeSd = static_cast<int>(i);
                    break;
                }
            }
            if (freeSd < 0) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            }
            m_sdPool[freeSd].inUse = true;
            m_sdPool[freeSd].sd    = sd;
            obj.sdSlot             = static_cast<int16_t>(freeSd);
            m_activeSecurityDescriptors++;
        } else {
            m_sdPool[obj.sdSlot].sd = sd;
        }
        m_totalAclSets++;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t queryObjectSecurity(
        uint32_t callerPid,
        uint64_t handle,
        micant::abi::MicaSecurityDescriptor& outSd
    ) noexcept {
        outSd = micant::abi::MicaSecurityDescriptor{};
        uint64_t flags = lockIrqSave();
        HandleEntry* ent = resolveHandleLocked(callerPid, handle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        const auto& obj = m_objects[ent->objectIdx];
        if (obj.sdSlot >= 0 && static_cast<size_t>(obj.sdSlot) < MAX_SECURITY_DESCS && m_sdPool[obj.sdSlot].inUse) {
            outSd = m_sdPool[obj.sdSlot].sd;
        } else {
            outSd.revision = 1u;
            outSd.control  = 0u; // Default NULL DACL
        }
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    int32_t registerObCallback(
        const micant::abi::MicaObCallbackRegistration& reg,
        void*& outRegHandle
    ) noexcept {
        outRegHandle = nullptr;
        if (!reg.preOperation && !reg.postOperation) {
            return static_cast<int32_t>(micant::abi::MICA_STATUS_INVALID_PARAMETER);
        }
        uint64_t flags = lockIrqSave();
        int freeIdx = -1;
        for (size_t i = 0; i < MAX_OB_CALLBACKS; ++i) {
            if (!m_obCallbacks[i].inUse) {
                freeIdx = static_cast<int>(i);
                break;
            }
        }
        if (freeIdx < 0) {
            unlockIrqRestore(flags);
            return static_cast<int32_t>(micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES);
        }
        uint32_t id = m_nextObCbId++;
        if (id == 0u) id = m_nextObCbId++;
        m_obCallbacks[freeIdx].inUse    = true;
        m_obCallbacks[freeIdx].handleId = id;
        m_obCallbacks[freeIdx].reg      = reg;
        __atomic_fetch_add(&m_activeObCallbacks, 1u, __ATOMIC_RELEASE);
        unlockIrqRestore(flags);
        outRegHandle = reinterpret_cast<void*>(0x0B500000ULL | static_cast<uint64_t>(id));
        return 0; // STATUS_SUCCESS
    }

    void unregisterObCallback(void* regHandle) noexcept {
        uint64_t raw = reinterpret_cast<uint64_t>(regHandle);
        if ((raw & 0xFFFF0000ULL) != 0x0B500000ULL) return;
        uint32_t id = static_cast<uint32_t>(raw & 0xFFFFULL);
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_OB_CALLBACKS; ++i) {
            if (m_obCallbacks[i].inUse && m_obCallbacks[i].handleId == id) {
                m_obCallbacks[i] = ObCallbackSlot{};
                if (m_activeObCallbacks > 0u) {
                    __atomic_fetch_sub(&m_activeObCallbacks, 1u, __ATOMIC_RELEASE);
                }
                break;
            }
        }
        unlockIrqRestore(flags);
    }

    void queryScaleTelemetry(uint32_t callerSessionId, micant::abi::MicaObScaleTelemetry& out) noexcept {
        out = micant::abi::MicaObScaleTelemetry{};
        out.magic             = 0x4F423530u; // 'OB50'
        out.maxObjects        = static_cast<uint32_t>(MAX_OBJECTS);
        out.maxHandlesPerProc = static_cast<uint32_t>(HANDLES_PER_PROC);
        out.callerSessionId   = callerSessionId;
        uint64_t flags = lockIrqSave();
        out.activeL1HandlePages       = m_activeL1HandlePages;
        out.peakL1HandlePages         = m_peakL1HandlePages;
        out.activeSecurityDescriptors = m_activeSecurityDescriptors;
        out.activeObCallbacks         = __atomic_load_n(&m_activeObCallbacks, __ATOMIC_ACQUIRE);
        out.totalL1PagesAllocated     = m_totalL1PagesAllocated;
        out.totalL1PagesFreed         = m_totalL1PagesFreed;
        out.totalAclSets              = m_totalAclSets;
        out.totalAclChecks            = m_totalAclChecks;
        out.totalAclDenials           = m_totalAclDenials;
        out.totalObPreOpCalls         = __atomic_load_n(&m_totalObPreOpCalls, __ATOMIC_RELAXED);
        out.totalObPostOpCalls        = __atomic_load_n(&m_totalObPostOpCalls, __ATOMIC_RELAXED);
        out.totalObAccessStrips       = __atomic_load_n(&m_totalObAccessStrips, __ATOMIC_RELAXED);
        uint32_t sessObjs = 0u;
        for (size_t i = 0; i < MAX_OBJECTS; ++i) {
            if (m_objects[i].inUse && startsWithIgnoreCase(m_objects[i].fullPath, "\\Sessions\\")) {
                sessObjs++;
            }
        }
        out.activeSessionObjects = sessObjs;
        unlockIrqRestore(flags);
    }
};

} // namespace micant::km::ob_sync
