// ============================================================================
// MicaNT: Freestanding Bare-Metal NT Job Objects (PsJob) & User-Mode APC
//         Queue Executive (KeApc)
// (include/micant/km/executive/job_apc_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 executive implementing:
//     1. BareMetalJobManager (PsJob):
//        - Refcounted Job Objects (MAX_JOBS = 16) with per-process isolated
//          handles (MICA_JOB_HANDLE_TAG = 0x36000000) & named lookup.
//        - Process-to-Job membership table (MAX_JOB_MEMBERS = 32) supporting
//          AssignProcessToJobObject + automatic child inheritance on
//          NtCreateUserProcess (0x58).
//        - Live quota enforcement:
//            * JOB_OBJECT_LIMIT_ACTIVE_PROCESS (denies spawn/assign -> QUOTA_EXCEEDED)
//            * JOB_OBJECT_LIMIT_PROCESS_MEMORY & JOB_OBJECT_LIMIT_JOB_MEMORY
//              (denies VirtualAlloc MEM_COMMIT -> COMMITMENT_LIMIT)
//            * JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (terminates all active members
//              when the final open handle to the Job Object is closed!)
//            * JOB_OBJECT_LIMIT_BREAKAWAY_OK / SILENT_BREAKAWAY_OK
//        - Lock-order-safe Job-to-IOCP notification batches (NEW_PROCESS,
//          EXIT_PROCESS, ABNORMAL_EXIT_PROCESS, ACTIVE_PROCESS_LIMIT,
//          ACTIVE_PROCESS_ZERO, PROCESS_MEMORY_LIMIT, JOB_MEMORY_LIMIT).
//        - Zero-leak teardown on NtClose, NtTerminateJobObject, normal exit,
//          and crash isolation.
//     2. BareMetalApcManager (KeApc):
//        - IRQ/SMP-safe per-TID FIFO user-mode APC queues (32 threads x 16 APCs),
//          deliverable on BOTH BSP and Physical AP Cores 1..3 via auto-armed
//          ntdll!KiUserApcDispatcher + NtContinue(ctx, testAlert=1)!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/job_apc.hpp"
#include "micant/shared/abi/sync.hpp"

namespace micant::km::job_apc_baremetal {

using namespace micant::abi;

struct JobIocpNotification {
    uint32_t iocpOwnerPid{0};
    uint64_t iocpHandle{0};
    uint64_t completionKey{0};
    uint32_t msgId{0};
    uint64_t pidValue{0};
};

struct JobIocpBatch {
    uint32_t            count{0};
    JobIocpNotification events[4]{};

    void push(uint32_t ownerPid, uint64_t hIocp, uint64_t key, uint32_t msgId, uint64_t pidVal) noexcept {
        if (hIocp == 0 || count >= 4u) return;
        events[count].iocpOwnerPid  = ownerPid;
        events[count].iocpHandle    = hIocp;
        events[count].completionKey = key;
        events[count].msgId         = msgId;
        events[count].pidValue      = pidVal;
        ++count;
    }
};

struct JobApcIrqSpinLock {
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

struct JobApcScopedLock {
    JobApcIrqSpinLock& lk;
    uint64_t           savedFlags;
    explicit JobApcScopedLock(JobApcIrqSpinLock& l) noexcept : lk(l), savedFlags(l.lockIrqSave()) {}
    ~JobApcScopedLock() noexcept { lk.unlockIrqRestore(savedFlags); }
    JobApcScopedLock(const JobApcScopedLock&) = delete;
    JobApcScopedLock& operator=(const JobApcScopedLock&) = delete;
};

// ============================================================================
// 1. BareMetalJobManager (PsJob)
// ============================================================================

class BareMetalJobManager {
public:
    static constexpr size_t MAX_JOBS        = 16;
    static constexpr size_t MAX_JOB_HANDLES = 32;
    static constexpr size_t MAX_JOB_MEMBERS = 32;

private:
    struct JobObject {
        bool     inUse{false};
        char     name[64]{};
        uint32_t handleCount{0};
        uint32_t activeProcesses{0};
        uint32_t totalProcesses{0};
        uint32_t totalTerminatedProcesses{0};

        uint32_t limitFlags{0};
        uint32_t activeProcessLimit{0};
        uint32_t priorityClass{0};
        uint64_t affinity{0};
        uint64_t perProcessUserTimeLimit{0};
        uint64_t processMemoryLimit{0};
        uint64_t jobMemoryLimit{0};

        uint64_t totalCommittedBytes{0};
        uint64_t peakProcessMemoryUsed{0};
        uint64_t peakJobMemoryUsed{0};

        // Milestone 51: NT Job Object CPU Rate Control (Class 15, Hard-Cap 200ms Budget Window)
        uint32_t cpuRateControlFlags{0};
        uint32_t cpuRate{0};              // 1..10000 (e.g. 2500 = 25% hard cap)
        uint32_t cpuWindowTicksUsed{0};   // Ticks consumed in current 20-tick (200ms) window
        uint32_t cpuThrottleCount{0};     // Total hard-cap throttle triggers
        uint32_t cpuThrottledTicks{0};    // Total ticks skipped while throttled
        uint64_t cpuWindowEpoch{0};       // Current 20-tick window index (globalTick / 20)

        // Associated IOCP for Job completion notifications
        uint32_t iocpOwnerPid{0};
        uint64_t iocpHandle{0};
        uint64_t iocpCompletionKey{0};
    };

    struct JobHandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint32_t jobSlot{0};
        uint32_t grantedAccess{MICA_JOB_OBJECT_ALL_ACCESS};
        uint32_t generation{1};
    };

    struct JobMemberSlot {
        bool     inUse{false};
        uint32_t pid{0};
        uint32_t jobSlot{0};
        uint64_t committedBytes{0};
    };

    JobApcIrqSpinLock m_lock{};
    JobObject         m_jobs[MAX_JOBS]{};
    JobHandleSlot     m_handles[MAX_JOB_HANDLES]{};
    JobMemberSlot     m_members[MAX_JOB_MEMBERS]{};

    uint64_t m_totalJobsCreated{0};
    uint64_t m_totalJobsDestroyed{0};
    uint64_t m_totalJobAssignments{0};
    uint64_t m_totalJobInherited{0};
    uint64_t m_totalJobTerminations{0};
    uint64_t m_totalKillOnCloseTriggered{0};
    uint64_t m_totalQuotaDenials{0};
    uint64_t m_totalJobIocpMessages{0};
    uint64_t m_totalCpuRateThrottles{0};
    uint64_t m_totalCpuRateWindowResets{0};

    static inline char toLowerAscii(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    }

    static inline bool namesEqualCI(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLowerAscii(*a) != toLowerAscii(*b)) return false;
            ++a; ++b;
        }
        return *a == *b;
    }

    static inline void copyName(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static inline uint64_t makeJobHandle(uint32_t slotIdx, uint32_t gen) noexcept {
        return MICA_JOB_HANDLE_TAG | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(slotIdx & 0xFFu);
    }

    static inline bool decodeJobHandle(uint64_t h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        if ((h & 0xFF000000ULL) != MICA_JOB_HANDLE_TAG) return false;
        outSlot = static_cast<uint32_t>(h & 0xFFu);
        outGen  = static_cast<uint32_t>((h >> 8) & 0xFFFFu);
        return outSlot < MAX_JOB_HANDLES;
    }

    JobHandleSlot* lookupHandleLocked(uint32_t callerPid, uint64_t handle) noexcept {
        uint32_t slot = 0, gen = 0;
        if (!decodeJobHandle(handle, slot, gen)) return nullptr;
        auto& h = m_handles[slot];
        if (!h.inUse || h.generation != gen || h.ownerPid != callerPid) return nullptr;
        if (h.jobSlot >= MAX_JOBS || !m_jobs[h.jobSlot].inUse) return nullptr;
        return &h;
    }

    int findMemberByPidLocked(uint32_t pid) const noexcept {
        if (pid == 0) return -1;
        for (size_t i = 0; i < MAX_JOB_MEMBERS; ++i) {
            if (m_members[i].inUse && m_members[i].pid == pid) return static_cast<int>(i);
        }
        return -1;
    }

    void maybeDestroyJobLocked(uint32_t jobSlot) noexcept {
        if (jobSlot >= MAX_JOBS || !m_jobs[jobSlot].inUse) return;
        auto& j = m_jobs[jobSlot];
        if (j.handleCount == 0 && j.activeProcesses == 0) {
            j = JobObject{};
            ++m_totalJobsDestroyed;
        }
    }

    void emitJobIocpLocked(const JobObject& j, uint32_t msgId, uint64_t pidVal, JobIocpBatch& batch) noexcept {
        if (j.iocpHandle != 0) {
            batch.push(j.iocpOwnerPid, j.iocpHandle, j.iocpCompletionKey, msgId, pidVal);
            ++m_totalJobIocpMessages;
        }
    }

    uint32_t addProcessToJobLocked(uint32_t jobSlot, uint32_t targetPid, bool isInherited, JobIocpBatch& batch) noexcept {
        if (jobSlot >= MAX_JOBS || !m_jobs[jobSlot].inUse || targetPid <= 4) {
            return MICA_STATUS_INVALID_PARAMETER;
        }
        if (findMemberByPidLocked(targetPid) >= 0) {
            return MICA_STATUS_ACCESS_DENIED;
        }
        auto& j = m_jobs[jobSlot];
        if ((j.limitFlags & MICA_JOB_OBJECT_LIMIT_ACTIVE_PROCESS) != 0 &&
            j.activeProcessLimit > 0 &&
            j.activeProcesses >= j.activeProcessLimit) {
            ++m_totalQuotaDenials;
            emitJobIocpLocked(j, MICA_JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT, 0ULL, batch);
            return MICA_STATUS_QUOTA_EXCEEDED;
        }
        int freeM = -1;
        for (size_t i = 0; i < MAX_JOB_MEMBERS; ++i) {
            if (!m_members[i].inUse) { freeM = static_cast<int>(i); break; }
        }
        if (freeM < 0) return MICA_STATUS_INSUFFICIENT_RESOURCES;

        m_members[freeM].inUse          = true;
        m_members[freeM].pid            = targetPid;
        m_members[freeM].jobSlot        = jobSlot;
        m_members[freeM].committedBytes = 0;

        ++j.activeProcesses;
        ++j.totalProcesses;
        if (isInherited) ++m_totalJobInherited;
        else             ++m_totalJobAssignments;

        emitJobIocpLocked(j, MICA_JOB_OBJECT_MSG_NEW_PROCESS, static_cast<uint64_t>(targetPid), batch);
        return MICA_STATUS_SUCCESS;
    }

public:
    static BareMetalJobManager& get() noexcept {
        static BareMetalJobManager s_instance;
        return s_instance;
    }

    static inline bool isJobHandle(uint64_t h) noexcept {
        return (h & 0xFF000000ULL) == MICA_JOB_HANDLE_TAG;
    }

    // SSN 0xA8: NtCreateJobObject / OpenJobObject
    uint32_t createOrOpenJob(
        uint32_t callerPid,
        const char* name,
        uint32_t desiredAccess,
        bool openExistingOnly,
        uint64_t& outHandle
    ) noexcept {
        JobApcScopedLock g(m_lock);
        outHandle = 0;
        bool hasName = (name != nullptr && name[0] != '\0');
        int foundJob = -1;
        if (hasName) {
            for (size_t i = 0; i < MAX_JOBS; ++i) {
                if (m_jobs[i].inUse && m_jobs[i].name[0] != '\0' && namesEqualCI(m_jobs[i].name, name)) {
                    foundJob = static_cast<int>(i);
                    break;
                }
            }
        }
        if (openExistingOnly && foundJob < 0) {
            return MICA_STATUS_OBJECT_NAME_NOT_FOUND;
        }

        int freeH = -1;
        for (size_t i = 0; i < MAX_JOB_HANDLES; ++i) {
            if (!m_handles[i].inUse) { freeH = static_cast<int>(i); break; }
        }
        if (freeH < 0) return MICA_STATUS_INSUFFICIENT_RESOURCES;

        bool existed = (foundJob >= 0);
        uint32_t jobIdx = 0;
        if (existed) {
            jobIdx = static_cast<uint32_t>(foundJob);
            ++m_jobs[jobIdx].handleCount;
        } else {
            int freeJ = -1;
            for (size_t i = 0; i < MAX_JOBS; ++i) {
                if (!m_jobs[i].inUse) { freeJ = static_cast<int>(i); break; }
            }
            if (freeJ < 0) return MICA_STATUS_INSUFFICIENT_RESOURCES;
            jobIdx = static_cast<uint32_t>(freeJ);
            m_jobs[jobIdx] = JobObject{};
            m_jobs[jobIdx].inUse       = true;
            m_jobs[jobIdx].handleCount = 1u;
            if (hasName) copyName(m_jobs[jobIdx].name, name, sizeof(m_jobs[jobIdx].name));
            ++m_totalJobsCreated;
        }

        uint32_t nextGen = (m_handles[freeH].generation + 1u) & 0xFFFFu;
        if (nextGen == 0) nextGen = 1u;
        m_handles[freeH].inUse         = true;
        m_handles[freeH].ownerPid      = callerPid;
        m_handles[freeH].jobSlot       = jobIdx;
        m_handles[freeH].grantedAccess = desiredAccess ? desiredAccess : MICA_JOB_OBJECT_ALL_ACCESS;
        m_handles[freeH].generation    = nextGen;

        outHandle = makeJobHandle(static_cast<uint32_t>(freeH), nextGen);
        return (existed && !openExistingOnly) ? MICA_STATUS_OBJECT_NAME_EXISTS : MICA_STATUS_SUCCESS;
    }

    // SSN 0xA9: NtAssignProcessToJobObject
    uint32_t assignProcessToJob(
        uint32_t callerPid,
        uint64_t jobHandle,
        uint32_t targetPid,
        JobIocpBatch& outBatch
    ) noexcept {
        JobApcScopedLock g(m_lock);
        auto* hs = lookupHandleLocked(callerPid, jobHandle);
        if (!hs) return MICA_STATUS_INVALID_HANDLE;
        if ((hs->grantedAccess & MICA_JOB_OBJECT_ASSIGN_PROCESS) == 0) return MICA_STATUS_ACCESS_DENIED;
        return addProcessToJobLocked(hs->jobSlot, targetPid, false, outBatch);
    }

    // Pre-spawn quota check on NtCreateUserProcess (0x58) so denied spawns leak 0 PFNs!
    uint32_t checkCanSpawnChild(uint32_t parentPid, bool breakawayRequested, JobIocpBatch& outBatch) noexcept {
        JobApcScopedLock g(m_lock);
        int mi = findMemberByPidLocked(parentPid);
        if (mi < 0) return MICA_STATUS_SUCCESS;
        auto& j = m_jobs[m_members[mi].jobSlot];
        if (!j.inUse) return MICA_STATUS_SUCCESS;
        if ((j.limitFlags & MICA_JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0) return MICA_STATUS_SUCCESS;
        if (breakawayRequested && (j.limitFlags & MICA_JOB_OBJECT_LIMIT_BREAKAWAY_OK) != 0) return MICA_STATUS_SUCCESS;
        if ((j.limitFlags & MICA_JOB_OBJECT_LIMIT_ACTIVE_PROCESS) != 0 &&
            j.activeProcessLimit > 0 &&
            j.activeProcesses >= j.activeProcessLimit) {
            ++m_totalQuotaDenials;
            emitJobIocpLocked(j, MICA_JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT, 0ULL, outBatch);
            return MICA_STATUS_QUOTA_EXCEEDED;
        }
        return MICA_STATUS_SUCCESS;
    }

    // Post-spawn automatic Job inheritance on NtCreateUserProcess (0x58)
    uint32_t inheritParentJob(uint32_t parentPid, uint32_t childPid, bool breakawayRequested, JobIocpBatch& outBatch) noexcept {
        JobApcScopedLock g(m_lock);
        int mi = findMemberByPidLocked(parentPid);
        if (mi < 0) return MICA_STATUS_SUCCESS;
        uint32_t jobSlot = m_members[mi].jobSlot;
        auto& j = m_jobs[jobSlot];
        if (!j.inUse) return MICA_STATUS_SUCCESS;
        if ((j.limitFlags & MICA_JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0) return MICA_STATUS_SUCCESS;
        if (breakawayRequested && (j.limitFlags & MICA_JOB_OBJECT_LIMIT_BREAKAWAY_OK) != 0) return MICA_STATUS_SUCCESS;
        return addProcessToJobLocked(jobSlot, childPid, true, outBatch);
    }

    // Live memory commitment quota enforcement on NtAllocateVirtualMemory (0x18)
    uint32_t checkAndChargeMemory(uint32_t pid, uint64_t bytes, JobIocpBatch& outBatch) noexcept {
        if (bytes == 0) return MICA_STATUS_SUCCESS;
        JobApcScopedLock g(m_lock);
        int mi = findMemberByPidLocked(pid);
        if (mi < 0) return MICA_STATUS_SUCCESS;
        auto& m = m_members[mi];
        auto& j = m_jobs[m.jobSlot];
        if (!j.inUse) return MICA_STATUS_SUCCESS;

        uint64_t newProcMem = m.committedBytes + bytes;
        uint64_t newJobMem  = j.totalCommittedBytes + bytes;
        if ((j.limitFlags & MICA_JOB_OBJECT_LIMIT_PROCESS_MEMORY) != 0 &&
            j.processMemoryLimit > 0 && newProcMem > j.processMemoryLimit) {
            ++m_totalQuotaDenials;
            emitJobIocpLocked(j, MICA_JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT, static_cast<uint64_t>(pid), outBatch);
            return MICA_STATUS_COMMITMENT_LIMIT;
        }
        if ((j.limitFlags & MICA_JOB_OBJECT_LIMIT_JOB_MEMORY) != 0 &&
            j.jobMemoryLimit > 0 && newJobMem > j.jobMemoryLimit) {
            ++m_totalQuotaDenials;
            emitJobIocpLocked(j, MICA_JOB_OBJECT_MSG_JOB_MEMORY_LIMIT, static_cast<uint64_t>(pid), outBatch);
            return MICA_STATUS_COMMITMENT_LIMIT;
        }
        m.committedBytes      = newProcMem;
        j.totalCommittedBytes = newJobMem;
        if (newProcMem > j.peakProcessMemoryUsed) j.peakProcessMemoryUsed = newProcMem;
        if (newJobMem  > j.peakJobMemoryUsed)     j.peakJobMemoryUsed     = newJobMem;
        return MICA_STATUS_SUCCESS;
    }

    void releaseMemory(uint32_t pid, uint64_t bytes) noexcept {
        if (bytes == 0) return;
        JobApcScopedLock g(m_lock);
        int mi = findMemberByPidLocked(pid);
        if (mi < 0) return;
        auto& m = m_members[mi];
        auto& j = m_jobs[m.jobSlot];
        uint64_t sub = (bytes > m.committedBytes) ? m.committedBytes : bytes;
        m.committedBytes -= sub;
        if (j.inUse) {
            j.totalCommittedBytes = (sub > j.totalCommittedBytes) ? 0ULL : (j.totalCommittedBytes - sub);
        }
    }

    // SSN 0xAA: NtSetInformationJobObject
    uint32_t setInformation(
        uint32_t callerPid,
        uint64_t jobHandle,
        uint32_t infoClass,
        const void* buf,
        uint32_t bufLen
    ) noexcept {
        JobApcScopedLock g(m_lock);
        auto* hs = lookupHandleLocked(callerPid, jobHandle);
        if (!hs) return MICA_STATUS_INVALID_HANDLE;
        if ((hs->grantedAccess & MICA_JOB_OBJECT_SET_ATTRIBUTES) == 0) return MICA_STATUS_ACCESS_DENIED;
        auto& j = m_jobs[hs->jobSlot];

        if (infoClass == MICA_JobObjectBasicLimitInformation) {
            if (!buf || bufLen < sizeof(MicaJobBasicLimitInfo)) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobBasicLimitInfo bi{};
            std::memcpy(&bi, buf, sizeof(bi));
            j.limitFlags              = bi.limitFlags;
            j.activeProcessLimit      = bi.activeProcessLimit;
            j.priorityClass           = bi.priorityClass;
            j.affinity                = bi.affinity;
            j.perProcessUserTimeLimit = bi.perProcessUserTimeLimit;
            return MICA_STATUS_SUCCESS;
        }
        if (infoClass == MICA_JobObjectExtendedLimitInformation) {
            if (!buf || bufLen < sizeof(MicaJobExtendedLimitInfo)) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobExtendedLimitInfo ei{};
            std::memcpy(&ei, buf, sizeof(ei));
            j.limitFlags              = ei.basicLimitInfo.limitFlags;
            j.activeProcessLimit      = ei.basicLimitInfo.activeProcessLimit;
            j.priorityClass           = ei.basicLimitInfo.priorityClass;
            j.affinity                = ei.basicLimitInfo.affinity;
            j.perProcessUserTimeLimit = ei.basicLimitInfo.perProcessUserTimeLimit;
            j.processMemoryLimit      = ei.processMemoryLimit;
            j.jobMemoryLimit          = ei.jobMemoryLimit;
            return MICA_STATUS_SUCCESS;
        }
        if (infoClass == MICA_JobObjectAssociateCompletionPortInformation) {
            if (!buf || bufLen < sizeof(MicaJobAssociateCompletionPort)) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobAssociateCompletionPort assoc{};
            std::memcpy(&assoc, buf, sizeof(assoc));
            j.iocpOwnerPid      = callerPid;
            j.iocpHandle        = assoc.completionPort;
            j.iocpCompletionKey = assoc.completionKey;
            return MICA_STATUS_SUCCESS;
        }
        if (infoClass == MICA_JobObjectCpuRateControlInformation) {
            if (!buf || bufLen < sizeof(MicaJobCpuRateControlInfo)) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobCpuRateControlInfo cr{};
            std::memcpy(&cr, buf, sizeof(cr));
            if ((cr.controlFlags & MICA_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE) != 0u) {
                if ((cr.controlFlags & MICA_JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP) != 0u &&
                    (cr.cpuRate == 0u || cr.cpuRate > 10000u)) {
                    return MICA_STATUS_INVALID_PARAMETER;
                }
                if ((cr.controlFlags & MICA_JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED) != 0u &&
                    (cr.cpuRate == 0u || cr.cpuRate > 9u)) {
                    return MICA_STATUS_INVALID_PARAMETER;
                }
            }
            j.cpuRateControlFlags = cr.controlFlags;
            j.cpuRate             = cr.cpuRate;
            j.cpuWindowTicksUsed  = 0u;
            return MICA_STATUS_SUCCESS;
        }
        return MICA_STATUS_INVALID_PARAMETER;
    }

    // SSN 0xAB: NtQueryInformationJobObject
    uint32_t queryInformation(
        uint32_t callerPid,
        uint64_t jobHandle,
        uint32_t infoClass,
        void* outBuf,
        uint32_t bufLen,
        uint32_t& outReturnLen
    ) noexcept {
        JobApcScopedLock g(m_lock);
        outReturnLen = 0;
        auto* hs = lookupHandleLocked(callerPid, jobHandle);
        if (!hs) return MICA_STATUS_INVALID_HANDLE;
        if ((hs->grantedAccess & MICA_JOB_OBJECT_QUERY) == 0) return MICA_STATUS_ACCESS_DENIED;
        const auto& j = m_jobs[hs->jobSlot];

        if (infoClass == MICA_JobObjectBasicAccountingInformation) {
            outReturnLen = sizeof(MicaJobBasicAccountingInfo);
            if (!outBuf || bufLen < outReturnLen) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobBasicAccountingInfo info{};
            info.totalProcesses           = j.totalProcesses;
            info.activeProcesses          = j.activeProcesses;
            info.totalTerminatedProcesses = j.totalTerminatedProcesses;
            info.peakProcessMemoryUsed    = j.peakProcessMemoryUsed;
            info.peakJobMemoryUsed        = j.peakJobMemoryUsed;
            std::memcpy(outBuf, &info, sizeof(info));
            return MICA_STATUS_SUCCESS;
        }
        if (infoClass == MICA_JobObjectBasicLimitInformation) {
            outReturnLen = sizeof(MicaJobBasicLimitInfo);
            if (!outBuf || bufLen < outReturnLen) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobBasicLimitInfo bi{};
            bi.limitFlags              = j.limitFlags;
            bi.activeProcessLimit      = j.activeProcessLimit;
            bi.priorityClass           = j.priorityClass;
            bi.affinity                = j.affinity;
            bi.perProcessUserTimeLimit = j.perProcessUserTimeLimit;
            std::memcpy(outBuf, &bi, sizeof(bi));
            return MICA_STATUS_SUCCESS;
        }
        if (infoClass == MICA_JobObjectExtendedLimitInformation) {
            outReturnLen = sizeof(MicaJobExtendedLimitInfo);
            if (!outBuf || bufLen < outReturnLen) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobExtendedLimitInfo ei{};
            ei.basicLimitInfo.limitFlags              = j.limitFlags;
            ei.basicLimitInfo.activeProcessLimit      = j.activeProcessLimit;
            ei.basicLimitInfo.priorityClass           = j.priorityClass;
            ei.basicLimitInfo.affinity                = j.affinity;
            ei.basicLimitInfo.perProcessUserTimeLimit = j.perProcessUserTimeLimit;
            ei.processMemoryLimit                     = j.processMemoryLimit;
            ei.jobMemoryLimit                         = j.jobMemoryLimit;
            ei.peakProcessMemoryUsed                  = j.peakProcessMemoryUsed;
            ei.peakJobMemoryUsed                      = j.peakJobMemoryUsed;
            std::memcpy(outBuf, &ei, sizeof(ei));
            return MICA_STATUS_SUCCESS;
        }
        if (infoClass == MICA_JobObjectBasicProcessIdList) {
            outReturnLen = sizeof(MicaJobProcessIdList);
            if (!outBuf || bufLen < outReturnLen) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobProcessIdList list{};
            list.numberOfAssignedProcesses = j.activeProcesses;
            uint32_t n = 0;
            for (size_t i = 0; i < MAX_JOB_MEMBERS && n < 16u; ++i) {
                if (m_members[i].inUse && m_members[i].jobSlot == hs->jobSlot) {
                    list.processIdList[n++] = m_members[i].pid;
                }
            }
            list.numberOfProcessIdsInList = n;
            std::memcpy(outBuf, &list, sizeof(list));
            return MICA_STATUS_SUCCESS;
        }
        if (infoClass == MICA_JobObjectCpuRateControlInformation) {
            outReturnLen = sizeof(MicaJobCpuRateControlInfo);
            if (!outBuf || bufLen < outReturnLen) return MICA_STATUS_INVALID_PARAMETER;
            MicaJobCpuRateControlInfo cr{};
            cr.controlFlags      = j.cpuRateControlFlags;
            cr.cpuRate           = j.cpuRate;
            cr.outThrottleCount  = j.cpuThrottleCount;
            cr.outThrottledTicks = j.cpuThrottledTicks;
            std::memcpy(outBuf, &cr, sizeof(cr));
            return MICA_STATUS_SUCCESS;
        }
        return MICA_STATUS_INVALID_PARAMETER;
    }

    // SSN 0xAC: Collect active member PIDs for NtTerminateJobObject
    uint32_t collectMembersForTerminate(
        uint32_t callerPid,
        uint64_t jobHandle,
        uint32_t* outPids,
        size_t& outCount,
        size_t maxOut
    ) noexcept {
        JobApcScopedLock g(m_lock);
        outCount = 0;
        auto* hs = lookupHandleLocked(callerPid, jobHandle);
        if (!hs) return MICA_STATUS_INVALID_HANDLE;
        if ((hs->grantedAccess & MICA_JOB_OBJECT_TERMINATE) == 0) return MICA_STATUS_ACCESS_DENIED;
        auto& j = m_jobs[hs->jobSlot];
        for (size_t i = 0; i < MAX_JOB_MEMBERS && outCount < maxOut; ++i) {
            if (m_members[i].inUse && m_members[i].jobSlot == hs->jobSlot) {
                outPids[outCount++] = m_members[i].pid;
            }
        }
        j.totalTerminatedProcesses += static_cast<uint32_t>(outCount);
        ++m_totalJobTerminations;
        return MICA_STATUS_SUCCESS;
    }

    // Close a single Job handle (triggers KILL_ON_JOB_CLOSE if final handle!)
    uint32_t closeJobHandle(
        uint32_t callerPid,
        uint64_t jobHandle,
        uint32_t* outKillPids,
        size_t& outKillCount,
        size_t maxKill
    ) noexcept {
        JobApcScopedLock g(m_lock);
        outKillCount = 0;
        auto* hs = lookupHandleLocked(callerPid, jobHandle);
        if (!hs) return MICA_STATUS_INVALID_HANDLE;
        uint32_t jobSlot = hs->jobSlot;
        hs->inUse    = false;
        hs->ownerPid = 0;

        auto& j = m_jobs[jobSlot];
        if (j.handleCount > 0) --j.handleCount;
        if (j.handleCount == 0) {
            if ((j.limitFlags & MICA_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0 && j.activeProcesses > 0) {
                for (size_t i = 0; i < MAX_JOB_MEMBERS && outKillCount < maxKill; ++i) {
                    if (m_members[i].inUse && m_members[i].jobSlot == jobSlot) {
                        outKillPids[outKillCount++] = m_members[i].pid;
                    }
                }
                if (outKillCount > 0) {
                    j.totalTerminatedProcesses += static_cast<uint32_t>(outKillCount);
                    ++m_totalKillOnCloseTriggered;
                }
            } else {
                maybeDestroyJobLocked(jobSlot);
            }
        }
        return MICA_STATUS_SUCCESS;
    }

    // Called on ANY process exit / kill / crash: updates accounting, emits IOCP msgs, frees empty Job!
    void notifyProcessExit(
        uint32_t dyingPid,
        uint32_t exitCode,
        bool forceAbnormal,
        JobIocpBatch& outBatch
    ) noexcept {
        JobApcScopedLock g(m_lock);
        int mi = findMemberByPidLocked(dyingPid);
        if (mi < 0) return;

        uint32_t jobSlot = m_members[mi].jobSlot;
        uint64_t freed   = m_members[mi].committedBytes;
        m_members[mi]    = JobMemberSlot{};

        if (jobSlot < MAX_JOBS && m_jobs[jobSlot].inUse) {
            auto& j = m_jobs[jobSlot];
            j.totalCommittedBytes = (freed > j.totalCommittedBytes) ? 0ULL : (j.totalCommittedBytes - freed);
            if (j.activeProcesses > 0) --j.activeProcesses;

            bool abnormal = forceAbnormal || ((exitCode & 0x80000000u) != 0u);
            emitJobIocpLocked(
                j,
                abnormal ? MICA_JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS : MICA_JOB_OBJECT_MSG_EXIT_PROCESS,
                static_cast<uint64_t>(dyingPid),
                outBatch
            );
            if (j.activeProcesses == 0) {
                emitJobIocpLocked(j, MICA_JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0ULL, outBatch);
            }
            maybeDestroyJobLocked(jobSlot);
        }
    }

    // Close all Job handles owned by a terminating process (triggers KILL_ON_JOB_CLOSE for orphaned Jobs!)
    void cleanupProcessJobHandles(
        uint32_t dyingPid,
        uint32_t* outKillPids,
        size_t& outKillCount,
        size_t maxKill
    ) noexcept {
        JobApcScopedLock g(m_lock);
        outKillCount = 0;
        for (size_t i = 0; i < MAX_JOB_HANDLES; ++i) {
            if (!m_handles[i].inUse || m_handles[i].ownerPid != dyingPid) continue;
            uint32_t jobSlot = m_handles[i].jobSlot;
            m_handles[i].inUse    = false;
            m_handles[i].ownerPid = 0;
            if (jobSlot < MAX_JOBS && m_jobs[jobSlot].inUse) {
                auto& j = m_jobs[jobSlot];
                if (j.iocpOwnerPid == dyingPid) {
                    j.iocpHandle   = 0;
                    j.iocpOwnerPid = 0;
                }
                if (j.handleCount > 0) --j.handleCount;
                if (j.handleCount == 0) {
                    if ((j.limitFlags & MICA_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0 && j.activeProcesses > 0) {
                        bool anyAdded = false;
                        for (size_t m = 0; m < MAX_JOB_MEMBERS && outKillCount < maxKill; ++m) {
                            if (m_members[m].inUse && m_members[m].jobSlot == jobSlot && m_members[m].pid != dyingPid) {
                                bool dup = false;
                                for (size_t k = 0; k < outKillCount; ++k) {
                                    if (outKillPids[k] == m_members[m].pid) { dup = true; break; }
                                }
                                if (!dup) {
                                    outKillPids[outKillCount++] = m_members[m].pid;
                                    anyAdded = true;
                                }
                            }
                        }
                        if (anyAdded) {
                            ++m_totalKillOnCloseTriggered;
                        }
                    } else {
                        maybeDestroyJobLocked(jobSlot);
                    }
                }
            }
        }
    }

    void fillTelemetry(MicaJobApcTelemetry& tel) noexcept {
        JobApcScopedLock g(m_lock);
        uint32_t aj = 0, ah = 0;
        for (size_t i = 0; i < MAX_JOBS; ++i)        if (m_jobs[i].inUse)    ++aj;
        for (size_t i = 0; i < MAX_JOB_HANDLES; ++i) if (m_handles[i].inUse) ++ah;
        tel.activeJobs                = aj;
        tel.activeJobHandles          = ah;
        tel.totalJobsCreated          = m_totalJobsCreated;
        tel.totalJobsDestroyed        = m_totalJobsDestroyed;
        tel.totalJobAssignments       = m_totalJobAssignments;
        tel.totalJobInherited         = m_totalJobInherited;
        tel.totalJobTerminations      = m_totalJobTerminations;
        tel.totalKillOnCloseTriggered = m_totalKillOnCloseTriggered;
        tel.totalQuotaDenials         = m_totalQuotaDenials;
        tel.totalJobIocpMessages      = m_totalJobIocpMessages;
    }

    // Milestone 51: Leaf-locked Job CPU Rate Hard-Cap Scheduler Hooks (20-tick / 200ms rolling window)
    [[nodiscard]] bool isPidCpuRateThrottled(uint32_t pid, uint64_t globalSchedTick) noexcept {
        if (pid == 0) return false;
        JobApcScopedLock g(m_lock);
        int mi = findMemberByPidLocked(pid);
        if (mi < 0) return false;
        auto& j = m_jobs[m_members[mi].jobSlot];
        if (!j.inUse) return false;
        constexpr uint32_t kHardCapMask = MICA_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | MICA_JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        if ((j.cpuRateControlFlags & kHardCapMask) != kHardCapMask || j.cpuRate == 0u || j.cpuRate >= 10000u) {
            return false;
        }
        constexpr uint64_t kWindowTicks = 20ULL; // 200 ms @ 100 Hz
        uint64_t epoch = globalSchedTick / kWindowTicks;
        if (j.cpuWindowEpoch != epoch) {
            j.cpuWindowEpoch     = epoch;
            j.cpuWindowTicksUsed = 0u;
            m_totalCpuRateWindowResets++;
        }
        uint32_t budget = static_cast<uint32_t>((kWindowTicks * j.cpuRate) / 10000ULL);
        if (budget < 1u) budget = 1u;
        if (j.cpuWindowTicksUsed >= budget) {
            j.cpuThrottledTicks++;
            return true;
        }
        return false;
    }

    [[nodiscard]] bool chargePidCpuRateTick(uint32_t pid, uint64_t globalSchedTick) noexcept {
        if (pid == 0) return false;
        JobApcScopedLock g(m_lock);
        int mi = findMemberByPidLocked(pid);
        if (mi < 0) return false;
        auto& j = m_jobs[m_members[mi].jobSlot];
        if (!j.inUse) return false;
        constexpr uint32_t kHardCapMask = MICA_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | MICA_JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        if ((j.cpuRateControlFlags & kHardCapMask) != kHardCapMask || j.cpuRate == 0u || j.cpuRate >= 10000u) {
            return false;
        }
        constexpr uint64_t kWindowTicks = 20ULL;
        uint64_t epoch = globalSchedTick / kWindowTicks;
        if (j.cpuWindowEpoch != epoch) {
            j.cpuWindowEpoch     = epoch;
            j.cpuWindowTicksUsed = 0u;
            m_totalCpuRateWindowResets++;
        }
        j.cpuWindowTicksUsed++;
        uint32_t budget = static_cast<uint32_t>((kWindowTicks * j.cpuRate) / 10000ULL);
        if (budget < 1u) budget = 1u;
        if (j.cpuWindowTicksUsed >= budget) {
            j.cpuThrottleCount++;
            m_totalCpuRateThrottles++;
            return true;
        }
        return false;
    }

    [[nodiscard]] uint64_t getTotalCpuRateThrottles() const noexcept { return m_totalCpuRateThrottles; }
    [[nodiscard]] uint64_t getTotalCpuRateWindowResets() const noexcept { return m_totalCpuRateWindowResets; }
};

// ============================================================================
// 2. BareMetalApcManager (KeApc — Per-Thread FIFO User-Mode APC Queues)
// ============================================================================

class BareMetalApcManager {
public:
    static constexpr size_t MAX_APC_THREADS = 32;
    static constexpr size_t APC_QUEUE_CAP   = 16;

private:
    struct ApcQueueSlot {
        bool             inUse{false};
        uint32_t         tid{0};
        uint32_t         ownerPid{0};
        uint32_t         head{0};
        uint32_t         tail{0};
        uint32_t         count{0};
        MicaApcCallFrame items[APC_QUEUE_CAP]{};
    };

    JobApcIrqSpinLock m_lock{};
    ApcQueueSlot      m_queues[MAX_APC_THREADS]{};
    uint64_t          m_totalApcsQueued{0};
    uint64_t          m_totalApcsDelivered{0};
    uint32_t          m_apApcsDelivered{0};

    int findQueueLocked(uint32_t tid) const noexcept {
        if (tid == 0) return -1;
        for (size_t i = 0; i < MAX_APC_THREADS; ++i) {
            if (m_queues[i].inUse && m_queues[i].tid == tid) return static_cast<int>(i);
        }
        return -1;
    }

public:
    static BareMetalApcManager& get() noexcept {
        static BareMetalApcManager s_instance;
        return s_instance;
    }

    uint32_t queueApc(
        uint32_t targetTid,
        uint32_t targetPid,
        uint64_t routineVa,
        uint64_t arg1,
        uint64_t arg2,
        uint64_t arg3
    ) noexcept {
        if (targetTid == 0 || routineVa < 0x10000ULL || routineVa >= 0x00007FFFFFFF0000ULL) {
            return MICA_STATUS_INVALID_PARAMETER;
        }
        JobApcScopedLock g(m_lock);
        int idx = findQueueLocked(targetTid);
        if (idx < 0) {
            for (size_t i = 0; i < MAX_APC_THREADS; ++i) {
                if (!m_queues[i].inUse) { idx = static_cast<int>(i); break; }
            }
            if (idx < 0) return MICA_STATUS_INSUFFICIENT_RESOURCES;
            m_queues[idx] = ApcQueueSlot{};
            m_queues[idx].inUse    = true;
            m_queues[idx].tid      = targetTid;
            m_queues[idx].ownerPid = targetPid;
        }
        auto& q = m_queues[idx];
        if (q.count >= APC_QUEUE_CAP) return MICA_STATUS_INSUFFICIENT_RESOURCES;
        q.items[q.tail] = MicaApcCallFrame{routineVa, arg1, arg2, arg3};
        q.tail = (q.tail + 1u) % APC_QUEUE_CAP;
        ++q.count;
        ++m_totalApcsQueued;
        return MICA_STATUS_SUCCESS;
    }

    bool hasPendingApc(uint32_t tid) noexcept {
        if (tid == 0) return false;
        JobApcScopedLock g(m_lock);
        int idx = findQueueLocked(tid);
        return (idx >= 0 && m_queues[idx].count > 0);
    }

    bool dequeueApc(uint32_t tid, MicaApcCallFrame& outApc, bool isApCore = false) noexcept {
        if (tid == 0) return false;
        JobApcScopedLock g(m_lock);
        int idx = findQueueLocked(tid);
        if (idx < 0 || m_queues[idx].count == 0) return false;
        auto& q = m_queues[idx];
        outApc = q.items[q.head];
        q.head = (q.head + 1u) % APC_QUEUE_CAP;
        --q.count;
        ++m_totalApcsDelivered;
        if (isApCore) ++m_apApcsDelivered;
        if (q.count == 0) {
            q = ApcQueueSlot{};
        }
        return true;
    }

    void cleanupThreadApcs(uint32_t tid) noexcept {
        if (tid == 0) return;
        JobApcScopedLock g(m_lock);
        int idx = findQueueLocked(tid);
        if (idx >= 0) m_queues[idx] = ApcQueueSlot{};
    }

    void cleanupProcessApcs(uint32_t ownerPid) noexcept {
        if (ownerPid == 0) return;
        JobApcScopedLock g(m_lock);
        for (size_t i = 0; i < MAX_APC_THREADS; ++i) {
            if (m_queues[i].inUse && m_queues[i].ownerPid == ownerPid) {
                m_queues[i] = ApcQueueSlot{};
            }
        }
    }

    void fillTelemetry(MicaJobApcTelemetry& tel) noexcept {
        JobApcScopedLock g(m_lock);
        uint32_t pending = 0;
        for (size_t i = 0; i < MAX_APC_THREADS; ++i) {
            if (m_queues[i].inUse) pending += m_queues[i].count;
        }
        tel.totalApcsQueued    = m_totalApcsQueued;
        tel.totalApcsDelivered = m_totalApcsDelivered;
        tel.pendingApcsCount   = pending;
        tel.apApcsDelivered    = m_apApcsDelivered;
    }
};

} // namespace micant::km::job_apc_baremetal
