// ============================================================================
// MicaNT: Sovereign Freestanding Windows NT x64 Kernel Debugging (Dbgk/Kd),
//         Event Tracing (ETW), Process/Image Notify Callbacks & MDMP Minidump
// (include/micant/km/executive/dbg_etw_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 bare-metal kernel executive:
//     - Process & Thread Kernel Handle Table (0x3A000000 / 0x42000000) with
//       per-PID ownership, generation validation & zero-leak teardown
//     - Authentic NT Dbgk Debug Object Engine (0x46000000) with 32-deep FIFO
//       debug event queues, PEB.BeingDebugged synchronization, hardware #BP/#DB
//       forwarding, OutputDebugString routing & crash/exit detach safety
//     - Authentic NT ETW (Event Tracing for Windows) Session & Provider Engine:
//       boot-started "NT Kernel Logger" + 7 dynamic named sessions, 64-entry
//       ring buffers, GUID/Level/Keyword filtering, Ring-0 WDK EtwRegister /
//       EtwWrite / EtwUnregister & Ring-3 StartTrace / EventRegister / ProcessTrace
//     - WDK PsSetCreateProcessNotifyRoutineEx & PsSetLoadImageNotifyRoutine bus
//     - Genuine Windows MDMP (0x504D444D) 5-Stream Minidump Binary Builder
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/km/hal/cpu.hpp"

namespace micant::km::dbg_etw_baremetal {

inline constexpr size_t MAX_PROC_THREAD_HANDLES  = 64;
inline constexpr size_t MAX_DEBUG_OBJECTS        = 16;
inline constexpr size_t MAX_DEBUG_QUEUE_EVENTS   = 32;
inline constexpr size_t MAX_ETW_SESSIONS         = 8;
inline constexpr size_t MAX_ETW_SESSION_EVENTS   = 64;
inline constexpr size_t MAX_ETW_SESSION_FILTERS  = 12;
inline constexpr size_t MAX_ETW_PROVIDERS        = 24;
inline constexpr size_t MAX_PS_NOTIFY_CALLBACKS  = 8;
inline constexpr size_t MAX_IMG_NOTIFY_CALLBACKS = 8;

inline uint64_t readTscSafe() noexcept {
#if defined(__x86_64__)
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
#else
    return 1ULL;
#endif
}

inline void copyStrSafe(char* dst, size_t dstCap, const char* src) noexcept {
    if (!dst || dstCap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < dstCap) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

inline bool strEqIgnoreCase(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = *a++;
        char cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb + 32);
        if (ca != cb) return false;
    }
    return *a == *b;
}

inline uint32_t computeCrc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = static_cast<uint32_t>(-(static_cast<int32_t>(crc & 1u)));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

struct ProcThreadHandleEntry {
    bool     inUse{false};
    bool     isThread{false};
    uint16_t gen{1};
    uint32_t ownerPid{0};
    uint32_t targetPid{0};
    uint32_t targetTid{0};
    uint32_t grantedAccess{0};
};

struct DebugObjectSlot {
    bool     inUse{false};
    uint16_t gen{1};
    uint32_t ownerPid{0};
    uint32_t attachedCount{0};
    uint32_t attachedPids[16]{};
    uint32_t head{0};
    uint32_t tail{0};
    uint32_t count{0};
    micant::abi::MicaDebugEvent queue[MAX_DEBUG_QUEUE_EVENTS]{};
};

struct EtwSessionProviderFilter {
    bool                  inUse{false};
    micant::abi::MicaGuid providerGuid{};
    uint64_t              matchAnyKeyword{0xFFFFFFFFFFFFFFFFULL};
    uint8_t               level{micant::abi::MICA_TRACE_LEVEL_VERBOSE};
};

struct EtwSessionSlot {
    bool     inUse{false};
    bool     isKernelLogger{false};
    uint32_t sessionId{0};
    uint32_t ownerPid{0};
    char     sessionName[64]{};
    uint32_t eventsWritten{0};
    uint32_t eventsLost{0};
    uint32_t nextSeq{1};
    uint32_t ringHead{0};
    uint32_t ringCount{0};
    EtwSessionProviderFilter filters[MAX_ETW_SESSION_FILTERS]{};
    micant::abi::MicaEtwEventRecord ring[MAX_ETW_SESSION_EVENTS]{};
};

struct EtwProviderSlot {
    bool                  inUse{false};
    bool                  isKernel{false};
    uint16_t              gen{1};
    uint32_t              ownerPid{0};
    micant::abi::MicaGuid providerGuid{};
    void*                 enableCallback{nullptr};
    void*                 callbackContext{nullptr};
    uint64_t              eventsEmitted{0};
};

class BareMetalDbgEtwEngine {
private:
    mutable volatile uint32_t m_lock{0};
    bool m_initialized{false};
    bool m_kdEnabled{true};

    ProcThreadHandleEntry m_ptHandles[MAX_PROC_THREAD_HANDLES]{};
    DebugObjectSlot       m_dbgObjects[MAX_DEBUG_OBJECTS]{};
    EtwSessionSlot        m_sessions[MAX_ETW_SESSIONS]{};
    EtwProviderSlot       m_providers[MAX_ETW_PROVIDERS]{};

    micant::abi::MicaPsCreateProcessNotifyExFn m_psNotifyCbs[MAX_PS_NOTIFY_CALLBACKS]{};
    micant::abi::MicaPsLoadImageNotifyFn       m_imgNotifyCbs[MAX_IMG_NOTIFY_CALLBACKS]{};

    // Telemetry counters
    uint32_t m_totalDebugEventsQueued{0};
    uint32_t m_totalBreakpointsHit{0};
    uint32_t m_totalSingleStepsHit{0};
    uint32_t m_totalOutputStrings{0};
    uint64_t m_totalVmReads{0};
    uint64_t m_totalVmWrites{0};
    uint64_t m_totalContextOps{0};
    uint32_t m_totalMinidumpsWritten{0};
    uint32_t m_totalHandlesReclaimed{0};

    uint64_t m_totalEtwEventsEmitted{0};
    uint64_t m_totalKernelEtwEvents{0};
    uint64_t m_totalUserEtwEvents{0};
    uint64_t m_totalPsNotifyCalls{0};
    uint64_t m_totalImgNotifyCalls{0};
    uint32_t m_totalEtwReclaimed{0};
    uint32_t m_nextSessionId{2};

    uint64_t lockIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
            while (__atomic_load_n(&m_lock, __ATOMIC_RELAXED) != 0u) {
                __asm__ __volatile__("pause" ::: "memory");
            }
        }
#else
        m_lock = 1u;
#endif
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) const noexcept {
#if defined(__x86_64__)
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
        if ((flags & (1ULL << 9)) != 0ULL) {
            __asm__ __volatile__("sti" ::: "memory");
        }
#else
        (void)flags;
        m_lock = 0u;
#endif
    }

    static uint64_t makePtHandle(bool isThread, uint16_t gen, size_t idx) noexcept {
        uint64_t tag = isThread ? micant::abi::MICA_THREAD_HANDLE_TAG : micant::abi::MICA_PROC_HANDLE_TAG;
        return tag | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(idx & 0xFFu);
    }

    static uint64_t makeDbgHandle(uint16_t gen, size_t idx) noexcept {
        return micant::abi::MICA_DBG_HANDLE_TAG |
               (static_cast<uint64_t>(gen & 0xFFFFu) << 8) |
               static_cast<uint64_t>(idx & 0xFFu);
    }

    static uint64_t makeProviderRegHandle(uint16_t gen, size_t idx) noexcept {
        return 0xE7000000ULL |
               (static_cast<uint64_t>(gen & 0xFFFFu) << 8) |
               static_cast<uint64_t>(idx & 0xFFu);
    }

    void enableFilterLocked(
        EtwSessionSlot& sess,
        const micant::abi::MicaGuid& guid,
        uint8_t level,
        uint64_t matchAnyKeyword
    ) noexcept {
        for (size_t i = 0; i < MAX_ETW_SESSION_FILTERS; ++i) {
            if (sess.filters[i].inUse && micant::abi::micaGuidEqual(sess.filters[i].providerGuid, guid)) {
                sess.filters[i].level = level;
                sess.filters[i].matchAnyKeyword = matchAnyKeyword;
                return;
            }
        }
        for (size_t i = 0; i < MAX_ETW_SESSION_FILTERS; ++i) {
            if (!sess.filters[i].inUse) {
                sess.filters[i].inUse = true;
                sess.filters[i].providerGuid = guid;
                sess.filters[i].level = level;
                sess.filters[i].matchAnyKeyword = matchAnyKeyword;
                return;
            }
        }
    }

    void disableFilterLocked(EtwSessionSlot& sess, const micant::abi::MicaGuid& guid) noexcept {
        for (size_t i = 0; i < MAX_ETW_SESSION_FILTERS; ++i) {
            if (sess.filters[i].inUse && micant::abi::micaGuidEqual(sess.filters[i].providerGuid, guid)) {
                sess.filters[i].inUse = false;
                return;
            }
        }
    }

    bool sessionMatchesLocked(
        const EtwSessionSlot& sess,
        const micant::abi::MicaGuid& providerGuid,
        uint8_t level,
        uint64_t keyword
    ) const noexcept {
        for (size_t i = 0; i < MAX_ETW_SESSION_FILTERS; ++i) {
            if (!sess.filters[i].inUse) continue;
            if (!micant::abi::micaGuidEqual(sess.filters[i].providerGuid, providerGuid)) continue;
            if (level > sess.filters[i].level) return false;
            if (keyword != 0ULL && sess.filters[i].matchAnyKeyword != 0ULL &&
                (keyword & sess.filters[i].matchAnyKeyword) == 0ULL) {
                return false;
            }
            return true;
        }
        return false;
    }

    void dispatchEventLocked(
        const micant::abi::MicaGuid& providerGuid,
        const micant::abi::MicaEtwEventDescriptor& desc,
        uint32_t pid,
        uint32_t tid,
        uint8_t cpuCore,
        const void* payload,
        uint32_t payloadLen,
        bool isKernelEvent
    ) noexcept {
        uint64_t ts = readTscSafe();
        uint16_t clampedLen = static_cast<uint16_t>(payloadLen > 72u ? 72u : payloadLen);

        m_totalEtwEventsEmitted++;
        if (isKernelEvent) m_totalKernelEtwEvents++;
        else m_totalUserEtwEvents++;

        for (size_t s = 0; s < MAX_ETW_SESSIONS; ++s) {
            auto& sess = m_sessions[s];
            if (!sess.inUse) continue;
            if (!sessionMatchesLocked(sess, providerGuid, desc.level, desc.keyword)) continue;

            uint32_t writePos = 0;
            if (sess.ringCount < MAX_ETW_SESSION_EVENTS) {
                writePos = (sess.ringHead + sess.ringCount) % static_cast<uint32_t>(MAX_ETW_SESSION_EVENTS);
                sess.ringCount++;
            } else {
                writePos = sess.ringHead;
                sess.ringHead = (sess.ringHead + 1u) % static_cast<uint32_t>(MAX_ETW_SESSION_EVENTS);
                sess.eventsLost++;
            }

            auto& rec = sess.ring[writePos];
            std::memset(&rec, 0, sizeof(rec));
            rec.timestampQpc   = ts;
            rec.keywords       = desc.keyword;
            rec.providerId     = providerGuid;
            rec.processId      = pid;
            rec.threadId       = tid;
            rec.eventId        = desc.id;
            rec.level          = desc.level;
            rec.opcode         = desc.opcode;
            rec.version        = desc.version;
            rec.cpuCore        = cpuCore;
            rec.payloadLength  = clampedLen;
            rec.sequenceNumber = sess.nextSeq++;
            rec.sessionId      = sess.sessionId;
            if (payload && clampedLen > 0u) {
                std::memcpy(rec.payload, payload, clampedLen);
            }
            sess.eventsWritten++;
        }
    }

public:
    static BareMetalDbgEtwEngine& get() noexcept {
        static BareMetalDbgEtwEngine instance;
        return instance;
    }

    void initialize() noexcept {
        uint64_t f = lockIrqSave();
        if (m_initialized) {
            unlockIrqRestore(f);
            return;
        }
        m_initialized = true;
        m_kdEnabled = true;

        // Boot-start canonical Session 1: "NT Kernel Logger"
        auto& kl = m_sessions[0];
        kl.inUse = true;
        kl.isKernelLogger = true;
        kl.sessionId = 1u;
        kl.ownerPid = 4u; // System
        copyStrSafe(kl.sessionName, sizeof(kl.sessionName), "NT Kernel Logger");
        enableFilterLocked(kl, micant::abi::MICA_ETW_GUID_KERNEL_PROCESS, micant::abi::MICA_TRACE_LEVEL_VERBOSE, 0xFFFFFFFFFFFFFFFFULL);
        enableFilterLocked(kl, micant::abi::MICA_ETW_GUID_KERNEL_IMAGE, micant::abi::MICA_TRACE_LEVEL_VERBOSE, 0xFFFFFFFFFFFFFFFFULL);
        enableFilterLocked(kl, micant::abi::MICA_ETW_GUID_KERNEL_DEBUG, micant::abi::MICA_TRACE_LEVEL_VERBOSE, 0xFFFFFFFFFFFFFFFFULL);
        enableFilterLocked(kl, micant::abi::MICA_ETW_GUID_ETWDRV_PROVIDER, micant::abi::MICA_TRACE_LEVEL_VERBOSE, 0xFFFFFFFFFFFFFFFFULL);

        // Register built-in kernel providers (slots 0..2, owned by System PID 4)
        const micant::abi::MicaGuid kBuiltins[3] = {
            micant::abi::MICA_ETW_GUID_KERNEL_PROCESS,
            micant::abi::MICA_ETW_GUID_KERNEL_IMAGE,
            micant::abi::MICA_ETW_GUID_KERNEL_DEBUG
        };
        for (size_t i = 0; i < 3; ++i) {
            m_providers[i].inUse = true;
            m_providers[i].isKernel = true;
            m_providers[i].gen = 1u;
            m_providers[i].ownerPid = 4u;
            m_providers[i].providerGuid = kBuiltins[i];
        }
        unlockIrqRestore(f);
    }

    bool isKdEnabled() const noexcept { return m_kdEnabled; }

    // ========================================================================
    // 1. Process & Thread Kernel Handle Management (0x3A / 0x42)
    // ========================================================================

    uint32_t openProcessOrThreadHandle(
        uint32_t ownerPid,
        bool isThread,
        uint32_t targetPid,
        uint32_t targetTid,
        uint32_t desiredAccess,
        uint64_t& outHandle
    ) noexcept {
        outHandle = 0ULL;
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_PROC_THREAD_HANDLES; ++i) {
            if (!m_ptHandles[i].inUse) {
                auto& h = m_ptHandles[i];
                h.inUse = true;
                h.isThread = isThread;
                if (h.gen == 0u) h.gen = 1u;
                h.ownerPid = ownerPid;
                h.targetPid = targetPid;
                h.targetTid = targetTid;
                h.grantedAccess = desiredAccess ? desiredAccess
                    : (isThread ? micant::abi::MICA_THREAD_ALL_ACCESS : micant::abi::MICA_PROCESS_ALL_ACCESS);
                outHandle = makePtHandle(isThread, h.gen, i);
                unlockIrqRestore(f);
                return 0u;
            }
        }
        unlockIrqRestore(f);
        return 0xC0000017u; // STATUS_NO_MEMORY
    }

    bool resolveProcessOrThreadHandle(
        uint32_t callerPid,
        uint64_t handle,
        bool expectThread,
        uint32_t requiredAccess,
        uint32_t& outTargetPid,
        uint32_t& outTargetTid
    ) const noexcept {
        // Support canonical pseudo-handles: -1 (CurrentProcess) / -2 (CurrentThread)
        if (!expectThread && handle == ~0ULL) {
            outTargetPid = callerPid;
            outTargetTid = callerPid + 100u;
            return true;
        }
        if (expectThread && handle == static_cast<uint64_t>(-2LL)) {
            outTargetPid = callerPid;
            outTargetTid = callerPid + 100u;
            return true;
        }

        uint64_t tag = handle & 0xFF000000ULL;
        uint64_t wantTag = expectThread ? micant::abi::MICA_THREAD_HANDLE_TAG : micant::abi::MICA_PROC_HANDLE_TAG;
        if (tag != wantTag) return false;
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        uint16_t gen = static_cast<uint16_t>((handle >> 8) & 0xFFFFu);
        if (idx >= MAX_PROC_THREAD_HANDLES) return false;

        uint64_t f = lockIrqSave();
        const auto& h = m_ptHandles[idx];
        bool ok = h.inUse && (h.isThread == expectThread) && (h.gen == gen) &&
                  (h.ownerPid == callerPid || callerPid == 4u) &&
                  ((requiredAccess == 0u) || ((h.grantedAccess & requiredAccess) == requiredAccess));
        if (ok) {
            outTargetPid = h.targetPid;
            outTargetTid = h.targetTid;
        }
        unlockIrqRestore(f);
        return ok;
    }

    uint32_t duplicateProcessOrThreadHandle(
        uint32_t srcPid,
        uint64_t srcHandle,
        uint32_t dstPid,
        uint32_t desiredAccess,
        uint32_t options,
        uint64_t& outHandle
    ) noexcept {
        outHandle = 0ULL;
        uint64_t tag = srcHandle & 0xFF000000ULL;
        bool isThread = (tag == micant::abi::MICA_THREAD_HANDLE_TAG);
        if (!isThread && tag != micant::abi::MICA_PROC_HANDLE_TAG) {
            return 0xC0000008u; // STATUS_INVALID_HANDLE
        }
        uint32_t targetPid = 0u, targetTid = 0u;
        if (!resolveProcessOrThreadHandle(srcPid, srcHandle, isThread, 0u, targetPid, targetTid)) {
            return 0xC0000008u;
        }
        uint32_t st = openProcessOrThreadHandle(dstPid, isThread, targetPid, targetTid, desiredAccess, outHandle);
        if (st == 0u && (options & 0x00000001u /*DUPLICATE_CLOSE_SOURCE*/) != 0u) {
            (void)closeProcessOrThreadHandle(srcPid, srcHandle);
        }
        return st;
    }

    uint32_t closeProcessOrThreadHandle(uint32_t callerPid, uint64_t handle) noexcept {
        uint64_t tag = handle & 0xFF000000ULL;
        if (tag != micant::abi::MICA_PROC_HANDLE_TAG && tag != micant::abi::MICA_THREAD_HANDLE_TAG) {
            return 0xC0000008u;
        }
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        uint16_t gen = static_cast<uint16_t>((handle >> 8) & 0xFFFFu);
        if (idx >= MAX_PROC_THREAD_HANDLES) return 0xC0000008u;

        uint64_t f = lockIrqSave();
        auto& h = m_ptHandles[idx];
        if (!h.inUse || h.gen != gen || (h.ownerPid != callerPid && callerPid != 4u)) {
            unlockIrqRestore(f);
            return 0xC0000008u;
        }
        h.inUse = false;
        h.gen++;
        if (h.gen == 0u) h.gen = 1u;
        unlockIrqRestore(f);
        return 0u;
    }

    void noteVmRead() noexcept    { __atomic_fetch_add(&m_totalVmReads, 1ULL, __ATOMIC_RELAXED); }
    void noteVmWrite() noexcept   { __atomic_fetch_add(&m_totalVmWrites, 1ULL, __ATOMIC_RELAXED); }
    void noteContextOp() noexcept { __atomic_fetch_add(&m_totalContextOps, 1ULL, __ATOMIC_RELAXED); }
    void noteMinidump() noexcept  { __atomic_fetch_add(&m_totalMinidumpsWritten, 1u, __ATOMIC_RELAXED); }

    // ========================================================================
    // 2. Dbgk Debug Object Subsystem (0x46000000)
    // ========================================================================

    uint32_t createDebugObject(uint32_t ownerPid, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_DEBUG_OBJECTS; ++i) {
            if (!m_dbgObjects[i].inUse) {
                auto& d = m_dbgObjects[i];
                d.inUse = true;
                if (d.gen == 0u) d.gen = 1u;
                d.ownerPid = ownerPid;
                d.attachedCount = 0u;
                d.head = d.tail = d.count = 0u;
                for (size_t k = 0; k < 16; ++k) d.attachedPids[k] = 0u;
                outHandle = makeDbgHandle(d.gen, i);
                unlockIrqRestore(f);
                return 0u;
            }
        }
        unlockIrqRestore(f);
        return 0xC0000017u;
    }

    uint32_t findOrCreateDefaultDebugObject(uint32_t ownerPid, uint64_t& outHandle) noexcept {
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_DEBUG_OBJECTS; ++i) {
            if (m_dbgObjects[i].inUse && m_dbgObjects[i].ownerPid == ownerPid) {
                outHandle = makeDbgHandle(m_dbgObjects[i].gen, i);
                unlockIrqRestore(f);
                return 0u;
            }
        }
        unlockIrqRestore(f);
        return createDebugObject(ownerPid, outHandle);
    }

    uint32_t attachTargetToDebugObject(
        uint32_t callerPid,
        uint64_t dbgHandle,
        uint32_t targetPid,
        uint32_t targetTid,
        uint64_t baseOfImage,
        uint64_t entryPointVa,
        const char* imageName,
        uint32_t& outDbgObjSlot
    ) noexcept {
        outDbgObjSlot = 0u;
        if ((dbgHandle & 0xFF000000ULL) != micant::abi::MICA_DBG_HANDLE_TAG) return 0xC0000008u;
        size_t idx = static_cast<size_t>(dbgHandle & 0xFFu);
        uint16_t gen = static_cast<uint16_t>((dbgHandle >> 8) & 0xFFFFu);
        if (idx >= MAX_DEBUG_OBJECTS) return 0xC0000008u;

        uint64_t f = lockIrqSave();
        auto& d = m_dbgObjects[idx];
        if (!d.inUse || d.gen != gen || d.ownerPid != callerPid) {
            unlockIrqRestore(f);
            return 0xC0000008u;
        }
        // Reject double-attach across all debug objects
        for (size_t s = 0; s < MAX_DEBUG_OBJECTS; ++s) {
            if (!m_dbgObjects[s].inUse) continue;
            for (uint32_t k = 0; k < m_dbgObjects[s].attachedCount; ++k) {
                if (m_dbgObjects[s].attachedPids[k] == targetPid) {
                    unlockIrqRestore(f);
                    return 0xC0000048u; // STATUS_PORT_ALREADY_SET
                }
            }
        }
        if (d.attachedCount >= 16u) {
            unlockIrqRestore(f);
            return 0xC0000017u;
        }
        d.attachedPids[d.attachedCount++] = targetPid;
        outDbgObjSlot = static_cast<uint32_t>(idx + 1u);

        // Enqueue canonical CREATE_PROCESS_DEBUG_EVENT on attach!
        micant::abi::MicaDebugEvent ev{};
        ev.dwDebugEventCode = micant::abi::MICA_DBG_EVENT_CREATE_PROCESS;
        ev.dwProcessId      = targetPid;
        ev.dwThreadId       = targetTid;
        ev.baseOfImage      = baseOfImage;
        ev.startAddress     = entryPointVa;
        copyStrSafe(ev.inlineText, sizeof(ev.inlineText), imageName ? imageName : "");
        pushDebugEventLocked(d, ev);
        unlockIrqRestore(f);
        return 0u;
    }

    uint32_t detachTargetFromDebugObject(
        uint32_t callerPid,
        uint64_t dbgHandle,
        uint32_t targetPid
    ) noexcept {
        uint64_t f = lockIrqSave();
        size_t startIdx = 0;
        size_t endIdx = MAX_DEBUG_OBJECTS;
        if (dbgHandle != 0ULL) {
            if ((dbgHandle & 0xFF000000ULL) != micant::abi::MICA_DBG_HANDLE_TAG) {
                unlockIrqRestore(f);
                return 0xC0000008u;
            }
            size_t idx = static_cast<size_t>(dbgHandle & 0xFFu);
            uint16_t gen = static_cast<uint16_t>((dbgHandle >> 8) & 0xFFFFu);
            if (idx >= MAX_DEBUG_OBJECTS || !m_dbgObjects[idx].inUse ||
                m_dbgObjects[idx].gen != gen || m_dbgObjects[idx].ownerPid != callerPid) {
                unlockIrqRestore(f);
                return 0xC0000008u;
            }
            startIdx = idx;
            endIdx = idx + 1;
        }
        for (size_t s = startIdx; s < endIdx; ++s) {
            auto& d = m_dbgObjects[s];
            if (!d.inUse || d.ownerPid != callerPid) continue;
            for (uint32_t k = 0; k < d.attachedCount; ++k) {
                if (d.attachedPids[k] == targetPid) {
                    for (uint32_t m = k + 1u; m < d.attachedCount; ++m) {
                        d.attachedPids[m - 1u] = d.attachedPids[m];
                    }
                    d.attachedCount--;
                    d.attachedPids[d.attachedCount] = 0u;
                    unlockIrqRestore(f);
                    return 0u;
                }
            }
        }
        unlockIrqRestore(f);
        return 0xC0000353u; // STATUS_DEBUGGER_INACTIVE
    }

    uint32_t closeDebugObject(
        uint32_t callerPid,
        uint64_t dbgHandle,
        uint32_t* outDetachedPids,
        size_t& outDetachedCount,
        size_t maxOut
    ) noexcept {
        outDetachedCount = 0;
        if ((dbgHandle & 0xFF000000ULL) != micant::abi::MICA_DBG_HANDLE_TAG) return 0xC0000008u;
        size_t idx = static_cast<size_t>(dbgHandle & 0xFFu);
        uint16_t gen = static_cast<uint16_t>((dbgHandle >> 8) & 0xFFFFu);
        if (idx >= MAX_DEBUG_OBJECTS) return 0xC0000008u;

        uint64_t f = lockIrqSave();
        auto& d = m_dbgObjects[idx];
        if (!d.inUse || d.gen != gen || (d.ownerPid != callerPid && callerPid != 4u)) {
            unlockIrqRestore(f);
            return 0xC0000008u;
        }
        for (uint32_t k = 0; k < d.attachedCount && outDetachedCount < maxOut; ++k) {
            if (outDetachedPids) outDetachedPids[outDetachedCount] = d.attachedPids[k];
            outDetachedCount++;
        }
        d.inUse = false;
        d.attachedCount = 0u;
        d.head = d.tail = d.count = 0u;
        d.gen++;
        if (d.gen == 0u) d.gen = 1u;
        unlockIrqRestore(f);
        return 0u;
    }

    bool enqueueEventForTargetPid(
        uint32_t targetPid,
        const micant::abi::MicaDebugEvent& ev,
        uint32_t& outDebuggerPid
    ) noexcept {
        outDebuggerPid = 0u;
        uint64_t f = lockIrqSave();
        for (size_t s = 0; s < MAX_DEBUG_OBJECTS; ++s) {
            auto& d = m_dbgObjects[s];
            if (!d.inUse) continue;
            for (uint32_t k = 0; k < d.attachedCount; ++k) {
                if (d.attachedPids[k] == targetPid) {
                    pushDebugEventLocked(d, ev);
                    outDebuggerPid = d.ownerPid;
                    if (ev.dwDebugEventCode == micant::abi::MICA_DBG_EVENT_EXCEPTION) {
                        if (ev.exceptionCode == 0x80000003u) m_totalBreakpointsHit++;
                        else if (ev.exceptionCode == 0x80000004u) m_totalSingleStepsHit++;
                    } else if (ev.dwDebugEventCode == micant::abi::MICA_DBG_EVENT_OUTPUT_STRING) {
                        m_totalOutputStrings++;
                    }
                    // Also mirror debug event into live ETW Kernel-Debug provider!
                    micant::abi::MicaEtwEventDescriptor desc{};
                    desc.id = micant::abi::MICA_ETW_EID_DBG_EVENT;
                    desc.level = micant::abi::MICA_TRACE_LEVEL_INFORMATION;
                    desc.opcode = static_cast<uint8_t>(ev.dwDebugEventCode);
                    desc.keyword = 0x10ULL;
                    struct DbgEtwPay { uint32_t evCode; uint32_t excCode; uint64_t addr; } pay{
                        ev.dwDebugEventCode, ev.exceptionCode, ev.exceptionAddress
                    };
                    dispatchEventLocked(
                        micant::abi::MICA_ETW_GUID_KERNEL_DEBUG, desc,
                        ev.dwProcessId, ev.dwThreadId, 0u, &pay, sizeof(pay), true
                    );
                    unlockIrqRestore(f);
                    return true;
                }
            }
        }
        unlockIrqRestore(f);
        return false;
    }

    uint32_t tryDequeueDebugEvent(
        uint32_t callerPid,
        uint64_t dbgHandle,
        micant::abi::MicaDebugEvent& outEv
    ) noexcept {
        uint64_t f = lockIrqSave();
        size_t startIdx = 0;
        size_t endIdx = MAX_DEBUG_OBJECTS;
        if (dbgHandle != 0ULL) {
            if ((dbgHandle & 0xFF000000ULL) != micant::abi::MICA_DBG_HANDLE_TAG) {
                unlockIrqRestore(f);
                return 0xC0000008u;
            }
            size_t idx = static_cast<size_t>(dbgHandle & 0xFFu);
            uint16_t gen = static_cast<uint16_t>((dbgHandle >> 8) & 0xFFFFu);
            if (idx >= MAX_DEBUG_OBJECTS || !m_dbgObjects[idx].inUse ||
                m_dbgObjects[idx].gen != gen || m_dbgObjects[idx].ownerPid != callerPid) {
                unlockIrqRestore(f);
                return 0xC0000008u;
            }
            startIdx = idx;
            endIdx = idx + 1;
        }
        for (size_t s = startIdx; s < endIdx; ++s) {
            auto& d = m_dbgObjects[s];
            if (!d.inUse || d.ownerPid != callerPid) continue;
            if (d.count > 0u) {
                outEv = d.queue[d.head];
                d.head = (d.head + 1u) % static_cast<uint32_t>(MAX_DEBUG_QUEUE_EVENTS);
                d.count--;
                unlockIrqRestore(f);
                return 0u; // STATUS_SUCCESS
            }
        }
        unlockIrqRestore(f);
        return 0x00000102u; // STATUS_TIMEOUT
    }

    /**
     * @brief Returns true if ContinueDebugEvent should resume targetPid from DebugSuspended.
     *        If an unread suspending exception (#BP/#DB) is still queued for targetPid, keep
     *        targetPid frozen until the debugger dequeues and continues that exception!
     */
    bool shouldResumeTargetOnContinue(
        uint32_t callerPid,
        uint64_t dbgHandle,
        uint32_t targetPid
    ) const noexcept {
        uint64_t f = lockIrqSave();
        size_t startIdx = 0;
        size_t endIdx = MAX_DEBUG_OBJECTS;
        if (dbgHandle != 0ULL && (dbgHandle & 0xFF000000ULL) == micant::abi::MICA_DBG_HANDLE_TAG) {
            size_t idx = static_cast<size_t>(dbgHandle & 0xFFu);
            if (idx < MAX_DEBUG_OBJECTS) { startIdx = idx; endIdx = idx + 1; }
        }
        bool hasPendingException = false;
        for (size_t s = startIdx; s < endIdx && !hasPendingException; ++s) {
            const auto& d = m_dbgObjects[s];
            if (!d.inUse || d.ownerPid != callerPid) continue;
            for (uint32_t k = 0; k < d.count; ++k) {
                uint32_t pos = (d.head + k) % static_cast<uint32_t>(MAX_DEBUG_QUEUE_EVENTS);
                const auto& ev = d.queue[pos];
                if (ev.dwProcessId == targetPid &&
                    ev.dwDebugEventCode == micant::abi::MICA_DBG_EVENT_EXCEPTION) {
                    hasPendingException = true;
                    break;
                }
            }
        }
        unlockIrqRestore(f);
        return !hasPendingException;
    }

    void queryDbgTelemetry(micant::abi::MicaDbgTelemetry& outTel) const noexcept {
        std::memset(&outTel, 0, sizeof(outTel));
        uint64_t f = lockIrqSave();
        outTel.magic = 0x44423632u;
        for (size_t i = 0; i < MAX_DEBUG_OBJECTS; ++i) {
            if (m_dbgObjects[i].inUse) outTel.activeDebugObjects++;
        }
        for (size_t i = 0; i < MAX_PROC_THREAD_HANDLES; ++i) {
            if (m_ptHandles[i].inUse) {
                if (m_ptHandles[i].isThread) outTel.activeThreadHandles++;
                else outTel.activeProcHandles++;
            }
        }
        outTel.totalDebugEventsQueued = m_totalDebugEventsQueued;
        outTel.totalBreakpointsHit    = m_totalBreakpointsHit;
        outTel.totalSingleStepsHit    = m_totalSingleStepsHit;
        outTel.totalOutputStrings     = m_totalOutputStrings;
        outTel.totalVmReads           = m_totalVmReads;
        outTel.totalVmWrites          = m_totalVmWrites;
        outTel.totalContextOps        = m_totalContextOps;
        outTel.totalMinidumpsWritten  = m_totalMinidumpsWritten;
        outTel.totalHandlesReclaimed  = m_totalHandlesReclaimed;
        outTel.kdDebuggerEnabled      = m_kdEnabled ? 1u : 0u;
        unlockIrqRestore(f);
    }

    // ========================================================================
    // 3. ETW (Event Tracing for Windows) Sessions & Providers
    // ========================================================================

    uint32_t startTraceSession(
        uint32_t ownerPid,
        const char* sessionName,
        uint32_t& outSessionId
    ) noexcept {
        outSessionId = 0u;
        if (!sessionName || !sessionName[0]) return 0xC000000Du;
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_ETW_SESSIONS; ++i) {
            if (m_sessions[i].inUse && strEqIgnoreCase(m_sessions[i].sessionName, sessionName)) {
                unlockIrqRestore(f);
                return 0xC0000035u; // STATUS_OBJECT_NAME_COLLISION (ERROR_ALREADY_EXISTS)
            }
        }
        for (size_t i = 0; i < MAX_ETW_SESSIONS; ++i) {
            if (!m_sessions[i].inUse) {
                auto& s = m_sessions[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse = true;
                s.isKernelLogger = false;
                s.sessionId = m_nextSessionId++;
                s.ownerPid = ownerPid;
                s.nextSeq = 1u;
                copyStrSafe(s.sessionName, sizeof(s.sessionName), sessionName);
                outSessionId = s.sessionId;
                unlockIrqRestore(f);
                return 0u;
            }
        }
        unlockIrqRestore(f);
        return 0xC0000017u;
    }

    uint32_t stopTraceSession(uint32_t callerPid, uint32_t sessionId, const char* sessionName) noexcept {
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_ETW_SESSIONS; ++i) {
            auto& s = m_sessions[i];
            if (!s.inUse) continue;
            bool match = (sessionId != 0u && s.sessionId == sessionId) ||
                         (sessionName && sessionName[0] && strEqIgnoreCase(s.sessionName, sessionName));
            if (!match) continue;
            if (s.isKernelLogger) {
                unlockIrqRestore(f);
                return 0xC0000022u; // Protect built-in NT Kernel Logger from accidental stop
            }
            if (s.ownerPid != callerPid && callerPid != 4u) {
                unlockIrqRestore(f);
                return 0xC0000022u;
            }
            s.inUse = false;
            unlockIrqRestore(f);
            return 0u;
        }
        unlockIrqRestore(f);
        return 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
    }

    uint32_t enableProviderOnSession(
        uint32_t sessionId,
        const micant::abi::MicaGuid& providerGuid,
        uint32_t controlCode,
        uint8_t level,
        uint64_t matchAnyKeyword
    ) noexcept {
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_ETW_SESSIONS; ++i) {
            auto& s = m_sessions[i];
            if (!s.inUse || s.sessionId != sessionId) continue;
            if (controlCode == micant::abi::MICA_ETW_CTRL_DISABLE_PROVIDER) {
                disableFilterLocked(s, providerGuid);
            } else {
                enableFilterLocked(s, providerGuid, level, matchAnyKeyword);
            }
            unlockIrqRestore(f);
            return 0u;
        }
        unlockIrqRestore(f);
        return 0xC0000034u;
    }

    uint32_t queryAllSessions(
        micant::abi::MicaEtwSessionInfo* outArr,
        uint32_t maxCount,
        uint32_t& outCount
    ) const noexcept {
        outCount = 0u;
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_ETW_SESSIONS && outCount < maxCount; ++i) {
            const auto& s = m_sessions[i];
            if (!s.inUse) continue;
            auto& dst = outArr[outCount++];
            std::memset(&dst, 0, sizeof(dst));
            dst.sessionId      = s.sessionId;
            dst.ownerPid       = s.ownerPid;
            dst.active         = 1u;
            dst.isKernelLogger = s.isKernelLogger ? 1u : 0u;
            dst.eventsWritten  = s.eventsWritten;
            dst.eventsLost     = s.eventsLost;
            dst.bufferedEvents = s.ringCount;
            uint32_t fcnt = 0u;
            for (size_t k = 0; k < MAX_ETW_SESSION_FILTERS; ++k) {
                if (s.filters[k].inUse) fcnt++;
            }
            dst.enabledProviderCount = fcnt;
            copyStrSafe(dst.sessionName, sizeof(dst.sessionName), s.sessionName);
        }
        unlockIrqRestore(f);
        return 0u;
    }

    uint32_t querySessionByNameOrId(
        uint32_t sessionId,
        const char* sessionName,
        micant::abi::MicaEtwSessionInfo& outInfo
    ) const noexcept {
        std::memset(&outInfo, 0, sizeof(outInfo));
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_ETW_SESSIONS; ++i) {
            const auto& s = m_sessions[i];
            if (!s.inUse) continue;
            bool match = (sessionId != 0u && s.sessionId == sessionId) ||
                         (sessionName && sessionName[0] && strEqIgnoreCase(s.sessionName, sessionName));
            if (!match) continue;
            outInfo.sessionId      = s.sessionId;
            outInfo.ownerPid       = s.ownerPid;
            outInfo.active         = 1u;
            outInfo.isKernelLogger = s.isKernelLogger ? 1u : 0u;
            outInfo.eventsWritten  = s.eventsWritten;
            outInfo.eventsLost     = s.eventsLost;
            outInfo.bufferedEvents = s.ringCount;
            uint32_t fcnt = 0u;
            for (size_t k = 0; k < MAX_ETW_SESSION_FILTERS; ++k) {
                if (s.filters[k].inUse) fcnt++;
            }
            outInfo.enabledProviderCount = fcnt;
            copyStrSafe(outInfo.sessionName, sizeof(outInfo.sessionName), s.sessionName);
            unlockIrqRestore(f);
            return 0u;
        }
        unlockIrqRestore(f);
        return 0xC0000034u;
    }

    int32_t registerProvider(
        uint32_t ownerPid,
        bool isKernel,
        const micant::abi::MicaGuid* providerGuid,
        void* enableCallback,
        void* callbackContext,
        uint64_t* outRegHandle
    ) noexcept {
        if (!providerGuid || !outRegHandle) return static_cast<int32_t>(0xC000000Du);
        *outRegHandle = 0ULL;
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_ETW_PROVIDERS; ++i) {
            if (!m_providers[i].inUse) {
                auto& p = m_providers[i];
                p.inUse = true;
                p.isKernel = isKernel;
                if (p.gen == 0u) p.gen = 1u;
                p.ownerPid = ownerPid;
                p.providerGuid = *providerGuid;
                p.enableCallback = enableCallback;
                p.callbackContext = callbackContext;
                p.eventsEmitted = 0ULL;
                *outRegHandle = makeProviderRegHandle(p.gen, i);
                unlockIrqRestore(f);
                return 0;
            }
        }
        unlockIrqRestore(f);
        return static_cast<int32_t>(0xC0000017u);
    }

    int32_t unregisterProvider(uint32_t callerPid, bool isKernelCall, uint64_t regHandle) noexcept {
        if ((regHandle & 0xFF000000ULL) != 0xE7000000ULL) return static_cast<int32_t>(0xC0000008u);
        size_t idx = static_cast<size_t>(regHandle & 0xFFu);
        uint16_t gen = static_cast<uint16_t>((regHandle >> 8) & 0xFFFFu);
        if (idx >= MAX_ETW_PROVIDERS) return static_cast<int32_t>(0xC0000008u);

        uint64_t f = lockIrqSave();
        auto& p = m_providers[idx];
        if (!p.inUse || p.gen != gen) {
            unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000008u);
        }
        if (!isKernelCall && (p.isKernel || (p.ownerPid != callerPid && callerPid != 4u))) {
            unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000022u);
        }
        p.inUse = false;
        p.gen++;
        if (p.gen == 0u) p.gen = 1u;
        unlockIrqRestore(f);
        return 0;
    }

    int32_t writeEvent(
        uint32_t callerPid,
        uint32_t callerTid,
        uint8_t cpuCore,
        bool isKernelCall,
        uint64_t regHandle,
        const micant::abi::MicaEtwEventDescriptor* desc,
        const void* payload,
        uint32_t payloadLen
    ) noexcept {
        if (!desc || (regHandle & 0xFF000000ULL) != 0xE7000000ULL) return static_cast<int32_t>(0xC000000Du);
        size_t idx = static_cast<size_t>(regHandle & 0xFFu);
        uint16_t gen = static_cast<uint16_t>((regHandle >> 8) & 0xFFFFu);
        if (idx >= MAX_ETW_PROVIDERS) return static_cast<int32_t>(0xC0000008u);

        uint64_t f = lockIrqSave();
        auto& p = m_providers[idx];
        if (!p.inUse || p.gen != gen) {
            unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000008u);
        }
        if (!isKernelCall && (p.isKernel || (p.ownerPid != callerPid && callerPid != 4u))) {
            unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000022u);
        }
        p.eventsEmitted++;
        dispatchEventLocked(p.providerGuid, *desc, callerPid, callerTid, cpuCore, payload, payloadLen, p.isKernel);
        unlockIrqRestore(f);
        return 0;
    }

    void emitKernelEvent(
        const micant::abi::MicaGuid& providerGuid,
        uint16_t eventId,
        uint8_t level,
        uint8_t opcode,
        uint64_t keyword,
        uint32_t pid,
        uint32_t tid,
        uint8_t cpuCore,
        const void* payload,
        uint32_t payloadLen
    ) noexcept {
        micant::abi::MicaEtwEventDescriptor desc{};
        desc.id = eventId;
        desc.version = 1u;
        desc.level = level;
        desc.opcode = opcode;
        desc.keyword = keyword;
        uint64_t f = lockIrqSave();
        if (m_initialized) {
            dispatchEventLocked(providerGuid, desc, pid, tid, cpuCore, payload, payloadLen, true);
        }
        unlockIrqRestore(f);
    }

    uint32_t readSessionEvents(
        uint32_t sessionId,
        const char* sessionName,
        uint32_t afterSeq,
        micant::abi::MicaEtwEventRecord* outRecs,
        uint32_t maxRecs,
        uint32_t& outCount,
        uint32_t& outLastSeq
    ) const noexcept {
        outCount = 0u;
        outLastSeq = afterSeq;
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_ETW_SESSIONS; ++i) {
            const auto& s = m_sessions[i];
            if (!s.inUse) continue;
            bool match = (sessionId != 0u && s.sessionId == sessionId) ||
                         (sessionName && sessionName[0] && strEqIgnoreCase(s.sessionName, sessionName));
            if (!match) continue;
            for (uint32_t k = 0; k < s.ringCount && outCount < maxRecs; ++k) {
                uint32_t pos = (s.ringHead + k) % static_cast<uint32_t>(MAX_ETW_SESSION_EVENTS);
                const auto& rec = s.ring[pos];
                if (rec.sequenceNumber > afterSeq) {
                    outRecs[outCount++] = rec;
                    if (rec.sequenceNumber > outLastSeq) outLastSeq = rec.sequenceNumber;
                }
            }
            unlockIrqRestore(f);
            return 0u;
        }
        unlockIrqRestore(f);
        return 0xC0000034u;
    }

    void queryEtwTelemetry(micant::abi::MicaEtwTelemetry& outTel) const noexcept {
        std::memset(&outTel, 0, sizeof(outTel));
        uint64_t f = lockIrqSave();
        outTel.magic = 0x45543632u;
        for (size_t i = 0; i < MAX_ETW_SESSIONS; ++i) {
            if (m_sessions[i].inUse) {
                outTel.activeSessions++;
                if (!m_sessions[i].isKernelLogger) outTel.activeUserSessions++;
            }
        }
        for (size_t i = 0; i < MAX_ETW_PROVIDERS; ++i) {
            if (m_providers[i].inUse) {
                outTel.activeProviders++;
                if (m_providers[i].isKernel) outTel.activeKernelProviders++;
                else outTel.activeUserProviders++;
            }
        }
        for (size_t i = 0; i < MAX_PS_NOTIFY_CALLBACKS; ++i) {
            if (m_psNotifyCbs[i]) outTel.activePsNotifyCbs++;
        }
        for (size_t i = 0; i < MAX_IMG_NOTIFY_CALLBACKS; ++i) {
            if (m_imgNotifyCbs[i]) outTel.activeImgNotifyCbs++;
        }
        outTel.totalEventsEmitted    = m_totalEtwEventsEmitted;
        outTel.totalKernelEvents     = m_totalKernelEtwEvents;
        outTel.totalUserEvents       = m_totalUserEtwEvents;
        outTel.totalPsNotifyCalls    = m_totalPsNotifyCalls;
        outTel.totalImgNotifyCalls   = m_totalImgNotifyCalls;
        outTel.totalReclaimedOnExit  = m_totalEtwReclaimed;
        unlockIrqRestore(f);
    }

    // ========================================================================
    // 4. WDK Process & Image Notify Callbacks (136-Export WDK)
    // ========================================================================

    int32_t psSetCreateProcessNotifyRoutineEx(
        micant::abi::MicaPsCreateProcessNotifyExFn routine,
        uint8_t remove
    ) noexcept {
        if (!routine) return static_cast<int32_t>(0xC000000Du);
        uint64_t f = lockIrqSave();
        if (remove != 0u) {
            for (size_t i = 0; i < MAX_PS_NOTIFY_CALLBACKS; ++i) {
                if (m_psNotifyCbs[i] == routine) {
                    m_psNotifyCbs[i] = nullptr;
                    unlockIrqRestore(f);
                    return 0;
                }
            }
            unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000225u); // STATUS_NOT_FOUND
        }
        for (size_t i = 0; i < MAX_PS_NOTIFY_CALLBACKS; ++i) {
            if (m_psNotifyCbs[i] == routine) {
                unlockIrqRestore(f);
                return 0;
            }
        }
        for (size_t i = 0; i < MAX_PS_NOTIFY_CALLBACKS; ++i) {
            if (!m_psNotifyCbs[i]) {
                m_psNotifyCbs[i] = routine;
                unlockIrqRestore(f);
                return 0;
            }
        }
        unlockIrqRestore(f);
        return static_cast<int32_t>(0xC000000Du);
    }

    int32_t psSetLoadImageNotifyRoutine(micant::abi::MicaPsLoadImageNotifyFn routine) noexcept {
        if (!routine) return static_cast<int32_t>(0xC000000Du);
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_IMG_NOTIFY_CALLBACKS; ++i) {
            if (m_imgNotifyCbs[i] == routine) {
                unlockIrqRestore(f);
                return 0;
            }
        }
        for (size_t i = 0; i < MAX_IMG_NOTIFY_CALLBACKS; ++i) {
            if (!m_imgNotifyCbs[i]) {
                m_imgNotifyCbs[i] = routine;
                unlockIrqRestore(f);
                return 0;
            }
        }
        unlockIrqRestore(f);
        return static_cast<int32_t>(0xC000009Au); // STATUS_INSUFFICIENT_RESOURCES
    }

    int32_t psRemoveLoadImageNotifyRoutine(micant::abi::MicaPsLoadImageNotifyFn routine) noexcept {
        if (!routine) return static_cast<int32_t>(0xC000000Du);
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_IMG_NOTIFY_CALLBACKS; ++i) {
            if (m_imgNotifyCbs[i] == routine) {
                m_imgNotifyCbs[i] = nullptr;
                unlockIrqRestore(f);
                return 0;
            }
        }
        unlockIrqRestore(f);
        return static_cast<int32_t>(0xC0000225u);
    }

    void notifyProcessCreate(
        uint32_t pid,
        uint32_t parentPid,
        uint32_t tid,
        const char* imageName,
        uint8_t cpuCore = 0u
    ) noexcept {
        // 1. Emit Microsoft-Windows-Kernel-Process START ETW event
        struct ProcStartPay { uint32_t pid; uint32_t parentPid; char name[48]; } pay{};
        pay.pid = pid;
        pay.parentPid = parentPid;
        copyStrSafe(pay.name, sizeof(pay.name), imageName ? imageName : "");
        emitKernelEvent(
            micant::abi::MICA_ETW_GUID_KERNEL_PROCESS,
            micant::abi::MICA_ETW_EID_PROC_START,
            micant::abi::MICA_TRACE_LEVEL_INFORMATION, 1u, 0x10ULL,
            pid, tid, cpuCore, &pay, sizeof(pay)
        );

        // 2. Snapshot and invoke WDK PsSetCreateProcessNotifyRoutineEx callbacks unlocked
        micant::abi::MicaPsCreateProcessNotifyExFn cbs[MAX_PS_NOTIFY_CALLBACKS]{};
        size_t n = 0;
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_PS_NOTIFY_CALLBACKS; ++i) {
            if (m_psNotifyCbs[i]) cbs[n++] = m_psNotifyCbs[i];
        }
        unlockIrqRestore(f);

        micant::abi::MicaPsCreateNotifyInfo info{};
        info.processId        = pid;
        info.parentProcessId  = parentPid;
        info.creatingThreadId = tid;
        info.isCreate         = 1u;
        info.exitStatus       = 0u;
        info.imageName        = imageName ? imageName : "";
        for (size_t i = 0; i < n; ++i) {
            __atomic_fetch_add(&m_totalPsNotifyCalls, 1ULL, __ATOMIC_RELAXED);
            cbs[i](&info);
        }
    }

    void notifyImageLoad(
        uint64_t imageBase,
        uint32_t imageSize,
        bool isKernelDriver,
        uint32_t pid,
        const char* imageName,
        uint8_t cpuCore = 0u
    ) noexcept {
        struct ImgPay { uint64_t base; uint32_t size; uint32_t isDrv; char name[48]; } pay{};
        pay.base = imageBase;
        pay.size = imageSize;
        pay.isDrv = isKernelDriver ? 1u : 0u;
        copyStrSafe(pay.name, sizeof(pay.name), imageName ? imageName : "");
        emitKernelEvent(
            micant::abi::MICA_ETW_GUID_KERNEL_IMAGE,
            micant::abi::MICA_ETW_EID_IMAGE_LOAD,
            micant::abi::MICA_TRACE_LEVEL_INFORMATION, 10u, 0x40ULL,
            pid, pid + 100u, cpuCore, &pay, sizeof(pay)
        );

        micant::abi::MicaPsLoadImageNotifyFn cbs[MAX_IMG_NOTIFY_CALLBACKS]{};
        size_t n = 0;
        uint64_t f = lockIrqSave();
        for (size_t i = 0; i < MAX_IMG_NOTIFY_CALLBACKS; ++i) {
            if (m_imgNotifyCbs[i]) cbs[n++] = m_imgNotifyCbs[i];
        }
        unlockIrqRestore(f);

        micant::abi::MicaPsImageInfo info{};
        info.imageBase      = imageBase;
        info.imageSize      = imageSize;
        info.isKernelDriver = isKernelDriver ? 1u : 0u;
        info.processId      = pid;
        info.imageName      = imageName ? imageName : "";
        for (size_t i = 0; i < n; ++i) {
            __atomic_fetch_add(&m_totalImgNotifyCalls, 1ULL, __ATOMIC_RELAXED);
            cbs[i](&info);
        }
    }

    /**
     * @brief Called at ALL 4 process exit/crash points:
     *        1. Emits Kernel-Process STOP ETW event & calls PsSetCreateProcessNotifyRoutineEx
     *        2. Delivers EXIT_PROCESS_DEBUG_EVENT if dyingPid was debugged
     *        3. Auto-reclaims ALL process/thread/debug handles, user ETW sessions & user ETW providers
     *           owned by dyingPid, returning any orphaned debuggee PIDs so caller clears BeingDebugged & resumes them!
     */
    void onProcessExitAndCleanup(
        uint32_t dyingPid,
        uint32_t exitCode,
        const char* imageName,
        uint32_t* outOrphanedDebuggees,
        size_t& outOrphanedCount,
        size_t maxOrphans,
        uint32_t& outWokenDebuggerPid
    ) noexcept {
        outOrphanedCount = 0;
        outWokenDebuggerPid = 0u;

        // 1. Emit Kernel-Process STOP ETW event
        struct ProcStopPay { uint32_t pid; uint32_t exitCode; char name[48]; } pay{};
        pay.pid = dyingPid;
        pay.exitCode = exitCode;
        copyStrSafe(pay.name, sizeof(pay.name), imageName ? imageName : "");
        emitKernelEvent(
            micant::abi::MICA_ETW_GUID_KERNEL_PROCESS,
            micant::abi::MICA_ETW_EID_PROC_STOP,
            micant::abi::MICA_TRACE_LEVEL_INFORMATION, 2u, 0x10ULL,
            dyingPid, dyingPid + 100u, 0u, &pay, sizeof(pay)
        );

        // 2. Invoke PsSetCreateProcessNotifyRoutineEx callbacks (isCreate = 0)
        micant::abi::MicaPsCreateProcessNotifyExFn cbs[MAX_PS_NOTIFY_CALLBACKS]{};
        size_t n = 0;
        {
            uint64_t f = lockIrqSave();
            for (size_t i = 0; i < MAX_PS_NOTIFY_CALLBACKS; ++i) {
                if (m_psNotifyCbs[i]) cbs[n++] = m_psNotifyCbs[i];
            }
            unlockIrqRestore(f);
        }
        micant::abi::MicaPsCreateNotifyInfo info{};
        info.processId  = dyingPid;
        info.isCreate   = 0u;
        info.exitStatus = exitCode;
        info.imageName  = imageName ? imageName : "";
        for (size_t i = 0; i < n; ++i) {
            __atomic_fetch_add(&m_totalPsNotifyCalls, 1ULL, __ATOMIC_RELAXED);
            cbs[i](&info);
        }

        // 3. Deliver EXIT_PROCESS_DEBUG_EVENT if dyingPid is debugged & remove from attached list
        uint64_t f = lockIrqSave();
        for (size_t s = 0; s < MAX_DEBUG_OBJECTS; ++s) {
            auto& d = m_dbgObjects[s];
            if (!d.inUse) continue;
            for (uint32_t k = 0; k < d.attachedCount; ++k) {
                if (d.attachedPids[k] == dyingPid) {
                    micant::abi::MicaDebugEvent ev{};
                    ev.dwDebugEventCode = micant::abi::MICA_DBG_EVENT_EXIT_PROCESS;
                    ev.dwProcessId      = dyingPid;
                    ev.dwThreadId       = dyingPid + 100u;
                    ev.exitCode         = exitCode;
                    pushDebugEventLocked(d, ev);
                    outWokenDebuggerPid = d.ownerPid;
                    for (uint32_t m = k + 1u; m < d.attachedCount; ++m) {
                        d.attachedPids[m - 1u] = d.attachedPids[m];
                    }
                    d.attachedCount--;
                    d.attachedPids[d.attachedCount] = 0u;
                    break;
                }
            }
        }

        // 4. Reclaim ALL process/thread handles owned by dyingPid
        for (size_t i = 0; i < MAX_PROC_THREAD_HANDLES; ++i) {
            if (m_ptHandles[i].inUse && m_ptHandles[i].ownerPid == dyingPid) {
                m_ptHandles[i].inUse = false;
                m_ptHandles[i].gen++;
                if (m_ptHandles[i].gen == 0u) m_ptHandles[i].gen = 1u;
                m_totalHandlesReclaimed++;
            }
        }

        // 5. Reclaim ALL DebugObjects owned by dyingPid & collect any orphaned debuggees!
        for (size_t s = 0; s < MAX_DEBUG_OBJECTS; ++s) {
            auto& d = m_dbgObjects[s];
            if (d.inUse && d.ownerPid == dyingPid) {
                for (uint32_t k = 0; k < d.attachedCount && outOrphanedCount < maxOrphans; ++k) {
                    if (outOrphanedDebuggees) outOrphanedDebuggees[outOrphanedCount] = d.attachedPids[k];
                    outOrphanedCount++;
                }
                d.inUse = false;
                d.attachedCount = 0u;
                d.head = d.tail = d.count = 0u;
                d.gen++;
                if (d.gen == 0u) d.gen = 1u;
                m_totalHandlesReclaimed++;
            }
        }

        // 6. Reclaim ALL Ring-3 ETW sessions & Ring-3 ETW providers owned by dyingPid
        for (size_t i = 0; i < MAX_ETW_SESSIONS; ++i) {
            if (m_sessions[i].inUse && !m_sessions[i].isKernelLogger && m_sessions[i].ownerPid == dyingPid) {
                m_sessions[i].inUse = false;
                m_totalEtwReclaimed++;
            }
        }
        for (size_t i = 0; i < MAX_ETW_PROVIDERS; ++i) {
            if (m_providers[i].inUse && !m_providers[i].isKernel && m_providers[i].ownerPid == dyingPid) {
                m_providers[i].inUse = false;
                m_providers[i].gen++;
                if (m_providers[i].gen == 0u) m_providers[i].gen = 1u;
                m_totalEtwReclaimed++;
            }
        }
        unlockIrqRestore(f);
    }

    // ========================================================================
    // 5. Canonical Windows MDMP (0x504D444D) 5-Stream Binary Minidump Builder
    // ========================================================================
    struct DumpModuleInput {
        uint64_t baseVa{0};
        uint32_t sizeOfImage{0};
        uint64_t entryPointVa{0};
        uint32_t pdataRva{0};
        uint32_t pdataSize{0};
        char     name[48]{};
    };

    static uint32_t buildMinidumpImage(
        uint8_t* outBuf,
        uint32_t outCap,
        uint32_t cpuCount,
        uint32_t threadId,
        uint32_t suspendCount,
        uint32_t priorityClass,
        uint32_t priority,
        uint64_t tebVa,
        uint64_t stackStartVa,
        const uint8_t* stackBytes,
        uint32_t stackByteLen,
        const micant::abi::MicaThreadContext64& ctx,
        uint32_t exceptionCode,
        uint64_t exceptionAddress,
        const DumpModuleInput* mods,
        uint32_t modCount,
        uint32_t& outCrc32
    ) noexcept {
        outCrc32 = 0u;
        if (!outBuf || outCap < 2048u) return 0u;
        std::memset(outBuf, 0, outCap);

        auto writeAt = [&](uint32_t off, const void* src, uint32_t len) -> bool {
            if (off + len > outCap) return false;
            std::memcpy(outBuf + off, src, len);
            return true;
        };

        // Layout:
        //   0x0000: MicaMdmpHeader (32 B)
        //   0x0020: 5 x MicaMdmpDirectory (60 B) -> ends at 0x005C, pad to 0x0060
        //   0x0060: Stream 0 — SystemInfoStream (56 B)
        //   0x0098: Context64 (256 B)
        //   0x0198: Stream 1 — ThreadListStream (4 B count + 48 B thread entry)
        //   0x01CC: Stream 2 — ExceptionStream (56 B)
        //   0x0204: Stream 3 — ModuleListStream (4 B count + modCount * 40 B + name strings)
        //   next:   Stream 4 — MemoryListStream (4 B count + 16 B desc) + stack snapshot bytes!

        uint32_t cursor = 0x60u;

        // Stream 0: SystemInfo
        uint32_t sysInfoRva = cursor;
        micant::abi::MicaMdmpSystemInfo si{};
        si.numberOfProcessors = static_cast<uint8_t>(cpuCount > 0 ? cpuCount : 1u);
        if (!writeAt(sysInfoRva, &si, sizeof(si))) return 0u;
        cursor += static_cast<uint32_t>(sizeof(si));

        // Shared Thread Context64 blob
        uint32_t ctxRva = cursor;
        if (!writeAt(ctxRva, &ctx, sizeof(ctx))) return 0u;
        cursor += static_cast<uint32_t>(sizeof(ctx));

        // Stack raw bytes (clamp so everything fits comfortably inside outCap)
        uint32_t maxStack = (outCap > 4096u) ? 2048u : 512u;
        uint32_t stackSz  = (stackBytes && stackByteLen > 0u) ? (stackByteLen > maxStack ? maxStack : stackByteLen) : 0u;

        // Stream 1: ThreadListStream
        uint32_t threadListRva = cursor;
        uint32_t threadCount = 1u;
        if (!writeAt(cursor, &threadCount, 4u)) return 0u;
        cursor += 4u;
        uint32_t threadEntryOff = cursor;
        cursor += static_cast<uint32_t>(sizeof(micant::abi::MicaMdmpThreadEntry));

        // Stream 2: ExceptionStream
        uint32_t excStreamRva = cursor;
        micant::abi::MicaMdmpExceptionStream es{};
        es.threadId         = threadId;
        es.exceptionCode    = exceptionCode ? exceptionCode : 0x80000003u;
        es.exceptionAddress = exceptionAddress ? exceptionAddress : ctx.rip;
        es.contextDataSize  = static_cast<uint32_t>(sizeof(ctx));
        es.contextDataRva   = ctxRva;
        if (!writeAt(excStreamRva, &es, sizeof(es))) return 0u;
        cursor += static_cast<uint32_t>(sizeof(es));

        // Stream 3: ModuleListStream (cap at 16 modules)
        if (modCount > 16u) modCount = 16u;
        uint32_t modListRva = cursor;
        if (!writeAt(cursor, &modCount, 4u)) return 0u;
        cursor += 4u;
        uint32_t modEntriesOff = cursor;
        cursor += modCount * static_cast<uint32_t>(sizeof(micant::abi::MicaMdmpModuleEntry));
        uint32_t modListSize = cursor - modListRva;

        // Write ASCII module names right after the ModuleList table
        for (uint32_t m = 0; m < modCount; ++m) {
            uint32_t nameRva = cursor;
            uint32_t nameLen = 0;
            while (mods[m].name[nameLen] && nameLen < 47u) ++nameLen;
            if (!writeAt(cursor, &nameLen, 4u)) return 0u;
            cursor += 4u;
            if (nameLen > 0u && !writeAt(cursor, mods[m].name, nameLen + 1u)) return 0u;
            cursor += nameLen + 1u;
            // Align to 4
            cursor = (cursor + 3u) & ~3u;

            micant::abi::MicaMdmpModuleEntry me{};
            me.baseOfImage   = mods[m].baseVa;
            me.sizeOfImage   = mods[m].sizeOfImage;
            me.moduleNameRva = nameRva;
            me.entryPointVa  = mods[m].entryPointVa;
            me.pdataRva      = mods[m].pdataRva;
            me.pdataSize     = mods[m].pdataSize;
            if (!writeAt(modEntriesOff + m * static_cast<uint32_t>(sizeof(me)), &me, sizeof(me))) return 0u;
        }

        // Stream 4: MemoryListStream + actual stack snapshot bytes
        uint32_t memListRva = cursor;
        uint32_t memRangeCount = (stackSz > 0u) ? 1u : 0u;
        if (!writeAt(cursor, &memRangeCount, 4u)) return 0u;
        cursor += 4u;
        uint32_t memDescOff = cursor;
        if (memRangeCount == 1u) {
            cursor += static_cast<uint32_t>(sizeof(micant::abi::MicaMdmpMemoryDesc));
        }
        uint32_t memListSize = cursor - memListRva;

        uint32_t stackRva = cursor;
        if (stackSz > 0u) {
            if (!writeAt(stackRva, stackBytes, stackSz)) return 0u;
            cursor += stackSz;
            micant::abi::MicaMdmpMemoryDesc md{};
            md.startOfMemoryRange = stackStartVa;
            md.dataSize           = stackSz;
            md.rva                = stackRva;
            if (!writeAt(memDescOff, &md, sizeof(md))) return 0u;
        }

        // Patch ThreadEntry now that stackRva is finalized
        micant::abi::MicaMdmpThreadEntry te{};
        te.threadId        = threadId;
        te.suspendCount    = suspendCount;
        te.priorityClass   = priorityClass;
        te.priority        = priority;
        te.tebVa           = tebVa;
        te.stackStartVa    = stackStartVa;
        te.stackDataSize   = stackSz;
        te.stackDataRva    = stackSz > 0u ? stackRva : 0u;
        te.contextDataSize = static_cast<uint32_t>(sizeof(ctx));
        te.contextDataRva  = ctxRva;
        if (!writeAt(threadEntryOff, &te, sizeof(te))) return 0u;

        // Write 5-Stream Directory at 0x20
        micant::abi::MicaMdmpDirectory dirs[5]{};
        dirs[0] = { micant::abi::MICA_MDMP_STREAM_SYSTEM_INFO, static_cast<uint32_t>(sizeof(si)), sysInfoRva };
        dirs[1] = { micant::abi::MICA_MDMP_STREAM_THREAD_LIST, 4u + static_cast<uint32_t>(sizeof(te)), threadListRva };
        dirs[2] = { micant::abi::MICA_MDMP_STREAM_EXCEPTION,   static_cast<uint32_t>(sizeof(es)), excStreamRva };
        dirs[3] = { micant::abi::MICA_MDMP_STREAM_MODULE_LIST, modListSize, modListRva };
        dirs[4] = { micant::abi::MICA_MDMP_STREAM_MEMORY_LIST, memListSize, memListRva };
        if (!writeAt(32u, dirs, sizeof(dirs))) return 0u;

        // Write Header & seal CRC32 over bytes [32..cursor)
        outCrc32 = computeCrc32(outBuf + 32u, cursor - 32u);
        micant::abi::MicaMdmpHeader hdr{};
        hdr.signature          = micant::abi::MICA_MDMP_SIGNATURE;
        hdr.version            = micant::abi::MICA_MDMP_VERSION;
        hdr.implVersion        = 0x0062u;
        hdr.numberOfStreams    = 5u;
        hdr.streamDirectoryRva = 32u;
        hdr.checkSum           = outCrc32;
        hdr.timeDateStamp      = static_cast<uint32_t>(readTscSafe() >> 16);
        hdr.flags              = 0x00000002ULL; // MiniDumpWithFullMemoryInfo
        if (!writeAt(0u, &hdr, sizeof(hdr))) return 0u;

        return cursor;
    }

private:
    void pushDebugEventLocked(DebugObjectSlot& d, const micant::abi::MicaDebugEvent& ev) noexcept {
        if (d.count >= MAX_DEBUG_QUEUE_EVENTS) {
            d.head = (d.head + 1u) % static_cast<uint32_t>(MAX_DEBUG_QUEUE_EVENTS);
            d.count--;
        }
        d.queue[d.tail] = ev;
        d.tail = (d.tail + 1u) % static_cast<uint32_t>(MAX_DEBUG_QUEUE_EVENTS);
        d.count++;
        m_totalDebugEventsQueued++;
    }
};

} // namespace micant::km::dbg_etw_baremetal
