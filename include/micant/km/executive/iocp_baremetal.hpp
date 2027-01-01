// ============================================================================
// MicaNT: Freestanding Bare-Metal NT I/O Completion Port (IOCP) & Async
//         OVERLAPPED IRP Executive
// (include/micant/km/executive/iocp_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 I/O Manager executive:
//     1. Kernel I/O Completion Ports (`\KernelObjects\IoCompletion`):
//        - Refcounted IOCP objects (`MAX_IOCPS = 16`) with 64-slot FIFO ring
//          queues, isolated per-process handles (`MICA_IOCP_HANDLE_TAG = 0x3E000000`),
//          and IRQ/SMP-safe spinlocking supporting simultaneous BSP + Physical AP
//          Core worker thread pools!
//     2. Handle-to-IOCP Association Table (`CreateIoCompletionPort`):
//        - Associates NTFS/Ext4 File handles & NPFS Pipe handles with an IOCP
//          plus a 64-bit completionKey.
//        - Respects authentic Win32 rule: if `(OVERLAPPED.hEvent & 1) != 0`,
//          completion signals the event WITHOUT queuing to the IOCP!
//     3. Pending Async OVERLAPPED IRP Queue (`MAX_PENDING_IRPS = 32`):
//        - Genuine non-blocking `STATUS_PENDING` (`ERROR_IO_PENDING = 997`) on
//          empty NPFS pipes; automatically completes when a peer writes or closes
//          (even across isolated hardware CR3s!), updates `OVERLAPPED.internal` /
//          `internalHigh`, signals `OVERLAPPED.hEvent`, & posts to IOCP!
//        - Authentic `CancelIoEx` (`STATUS_CANCELLED = 0xC0000120`) cancellation!
//     4. Zero-leak teardown on CloseHandle, normal exit, & crash isolation!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/io.hpp"

namespace micant::km::io_baremetal {

using namespace micant::abi;

struct CompletedIrpNotification {
    uint32_t ownerPid{0};
    uint64_t ownerCr3{0};
    uint64_t fileHandle{0};
    uint64_t userBufVa{0};
    uint64_t overlappedVa{0};
    uint64_t hEvent{0};
    uint32_t status{0};
    uint32_t bytesTransferred{0};
    uint32_t reqLen{0};
};

class BareMetalIoCompletionManager {
public:
    static constexpr size_t MAX_IOCPS         = 16;
    static constexpr size_t MAX_IOCP_HANDLES  = 32;
    static constexpr size_t MAX_HANDLE_ASSOCS = 48;
    static constexpr size_t MAX_PENDING_IRPS  = 32;
    static constexpr size_t IOCP_QUEUE_CAP    = 64;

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

    struct IocpObject {
        bool                   inUse{false};
        uint32_t               refCount{0};       // Active handles + handle associations
        uint32_t               maxConcurrency{0};
        uint32_t               head{0};
        uint32_t               tail{0};
        uint32_t               count{0};
        MicaIoCompletionPacket queue[IOCP_QUEUE_CAP]{};
    };

    struct IocpHandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint32_t iocpSlot{0};
        uint32_t generation{1};
    };

    struct HandleAssocSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t fileOrPipeHandle{0};
        uint32_t iocpSlot{0};
        uint64_t completionKey{0};
    };

    struct PendingIrpSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t ownerCr3{0};
        uint64_t fileHandle{0};
        uint64_t userBufVa{0};
        uint32_t reqLen{0};
        uint64_t overlappedVa{0};
        uint64_t hEvent{0};
    };

    IrqSpinLock     m_lock{};
    IocpObject      m_iocps[MAX_IOCPS]{};
    IocpHandleSlot  m_handles[MAX_IOCP_HANDLES]{};
    HandleAssocSlot m_assocs[MAX_HANDLE_ASSOCS]{};
    PendingIrpSlot  m_pendingIrps[MAX_PENDING_IRPS]{};

    uint64_t m_totalIocpsCreated{0};
    uint64_t m_totalIocpsDestroyed{0};
    uint64_t m_totalPacketsPosted{0};
    uint64_t m_totalPacketsDequeued{0};
    uint64_t m_totalAsyncIosSubmitted{0};
    uint64_t m_totalAsyncIosCompleted{0};
    uint64_t m_totalAsyncIosCancelled{0};
    uint64_t m_totalOverlappedEventsSignaled{0};
    // Milestone 139: Live Cancel-Safe IRP Queue (IoCsq) backing pending async IRPs
    uint32_t m_csqEnqueued{0};
    uint32_t m_csqDequeued{0};
    uint32_t m_csqCancelled{0};
    uint32_t m_csqPendingNow{0};

    static inline uint64_t makeIocpHandle(uint32_t slotIdx, uint32_t gen) noexcept {
        return MICA_IOCP_HANDLE_TAG | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(slotIdx & 0xFFu);
    }

    static inline bool decodeIocpHandle(uint64_t h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        if ((h & 0xFF000000ULL) != MICA_IOCP_HANDLE_TAG) return false;
        outSlot = static_cast<uint32_t>(h & 0xFFu);
        outGen  = static_cast<uint32_t>((h >> 8) & 0xFFFFu);
        return outSlot < MAX_IOCP_HANDLES;
    }

    IocpHandleSlot* lookupHandleLocked(uint32_t callerPid, uint64_t handle) noexcept {
        uint32_t slot = 0, gen = 0;
        if (!decodeIocpHandle(handle, slot, gen)) return nullptr;
        auto& h = m_handles[slot];
        if (!h.inUse || h.generation != gen || h.ownerPid != callerPid) return nullptr;
        if (h.iocpSlot >= MAX_IOCPS || !m_iocps[h.iocpSlot].inUse) return nullptr;
        return &h;
    }

    void releaseIocpRefLocked(uint32_t iocpSlot) noexcept {
        if (iocpSlot >= MAX_IOCPS || !m_iocps[iocpSlot].inUse) return;
        if (m_iocps[iocpSlot].refCount > 0) --m_iocps[iocpSlot].refCount;
        if (m_iocps[iocpSlot].refCount == 0) {
            m_iocps[iocpSlot].inUse = false;
            m_iocps[iocpSlot].count = 0;
            m_iocps[iocpSlot].head  = 0;
            m_iocps[iocpSlot].tail  = 0;
            ++m_totalIocpsDestroyed;
        }
    }

    bool enqueuePacketLocked(uint32_t iocpSlot, const MicaIoCompletionPacket& pkt) noexcept {
        if (iocpSlot >= MAX_IOCPS || !m_iocps[iocpSlot].inUse) return false;
        auto& q = m_iocps[iocpSlot];
        if (q.count >= IOCP_QUEUE_CAP) return false;
        q.queue[q.tail] = pkt;
        q.tail = (q.tail + 1u) % IOCP_QUEUE_CAP;
        ++q.count;
        ++m_totalPacketsPosted;
        return true;
    }

    void postAssocPacketLocked(
        uint32_t ownerPid,
        uint64_t fileHandle,
        uint64_t overlappedVa,
        uint64_t hEvent,
        uint32_t status,
        uint32_t bytesTransferred
    ) noexcept {
        // Authentic Win32 contract: low bit of OVERLAPPED.hEvent == 1 suppresses IOCP delivery!
        if ((hEvent & 1ULL) != 0ULL) return;
        for (size_t i = 0; i < MAX_HANDLE_ASSOCS; ++i) {
            if (m_assocs[i].inUse &&
                m_assocs[i].ownerPid == ownerPid &&
                m_assocs[i].fileOrPipeHandle == fileHandle) {
                MicaIoCompletionPacket pkt{};
                pkt.completionKey    = m_assocs[i].completionKey;
                pkt.overlappedVa     = overlappedVa;
                pkt.status           = status;
                pkt.bytesTransferred = bytesTransferred;
                enqueuePacketLocked(m_assocs[i].iocpSlot, pkt);
                return;
            }
        }
    }

public:
    static BareMetalIoCompletionManager& get() noexcept {
        static BareMetalIoCompletionManager s_instance;
        return s_instance;
    }

    static inline bool isIocpHandle(uint64_t h) noexcept {
        return (h & 0xFF000000ULL) == MICA_IOCP_HANDLE_TAG;
    }

    // SSN 0x7E: Create new IOCP and/or associate file/pipe handle with IOCP
    uint32_t createOrAssociate(
        uint32_t callerPid,
        uint64_t fileHandle,
        uint64_t existingIocpHandle,
        uint64_t completionKey,
        uint32_t maxConcurrency,
        uint64_t& outIocpHandle
    ) noexcept {
        ScopedLock g(m_lock);
        outIocpHandle = 0;

        bool hasFile = (fileHandle != 0ULL && fileHandle != 0xFFFFFFFFFFFFFFFFULL && fileHandle != 0xFFFFFFFFULL);
        uint32_t targetIocpSlot = ~0u;
        uint64_t resultHandle   = existingIocpHandle;
        bool createdNew         = false;

        if (existingIocpHandle != 0ULL) {
            auto* hs = lookupHandleLocked(callerPid, existingIocpHandle);
            if (!hs) return MICA_STATUS_INVALID_HANDLE;
            targetIocpSlot = hs->iocpSlot;
        } else {
            // Allocate new IOCP object + handle
            int freeObj = -1;
            for (size_t i = 0; i < MAX_IOCPS; ++i) {
                if (!m_iocps[i].inUse) { freeObj = static_cast<int>(i); break; }
            }
            if (freeObj < 0) return 0xC000009Au;

            int freeH = -1;
            for (size_t i = 0; i < MAX_IOCP_HANDLES; ++i) {
                if (!m_handles[i].inUse) { freeH = static_cast<int>(i); break; }
            }
            if (freeH < 0) return 0xC000009Au;

            auto& obj = m_iocps[freeObj];
            obj = IocpObject{};
            obj.inUse          = true;
            obj.refCount       = 1u; // Owned by the newly created handle
            obj.maxConcurrency = maxConcurrency;
            ++m_totalIocpsCreated;

            uint32_t nextGen = (m_handles[freeH].generation + 1u) & 0xFFFFu;
            if (nextGen == 0) nextGen = 1u;
            m_handles[freeH].inUse      = true;
            m_handles[freeH].ownerPid   = callerPid;
            m_handles[freeH].iocpSlot   = static_cast<uint32_t>(freeObj);
            m_handles[freeH].generation = nextGen;

            targetIocpSlot = static_cast<uint32_t>(freeObj);
            resultHandle   = makeIocpHandle(static_cast<uint32_t>(freeH), nextGen);
            createdNew     = true;
        }

        if (hasFile) {
            // Check duplicate association on same handle
            for (size_t i = 0; i < MAX_HANDLE_ASSOCS; ++i) {
                if (m_assocs[i].inUse &&
                    m_assocs[i].ownerPid == callerPid &&
                    m_assocs[i].fileOrPipeHandle == fileHandle) {
                    if (createdNew) {
                        uint32_t hs = 0, hg = 0;
                        decodeIocpHandle(resultHandle, hs, hg);
                        m_handles[hs].inUse = false;
                        releaseIocpRefLocked(targetIocpSlot);
                    }
                    return MICA_STATUS_INVALID_PARAMETER; // Already associated!
                }
            }
            int freeA = -1;
            for (size_t i = 0; i < MAX_HANDLE_ASSOCS; ++i) {
                if (!m_assocs[i].inUse) { freeA = static_cast<int>(i); break; }
            }
            if (freeA < 0) {
                if (createdNew) {
                    uint32_t hs = 0, hg = 0;
                    decodeIocpHandle(resultHandle, hs, hg);
                    m_handles[hs].inUse = false;
                    releaseIocpRefLocked(targetIocpSlot);
                }
                return 0xC000009Au;
            }
            m_assocs[freeA].inUse            = true;
            m_assocs[freeA].ownerPid         = callerPid;
            m_assocs[freeA].fileOrPipeHandle = fileHandle;
            m_assocs[freeA].iocpSlot         = targetIocpSlot;
            m_assocs[freeA].completionKey    = completionKey;
            ++m_iocps[targetIocpSlot].refCount;
        }

        outIocpHandle = resultHandle;
        return 0u;
    }

    // SSN 0x7F: PostQueuedCompletionStatus
    uint32_t postCompletion(
        uint32_t callerPid,
        uint64_t iocpHandle,
        uint64_t completionKey,
        uint64_t overlappedVa,
        uint32_t status,
        uint32_t bytesTransferred
    ) noexcept {
        ScopedLock g(m_lock);
        auto* hs = lookupHandleLocked(callerPid, iocpHandle);
        if (!hs) return MICA_STATUS_INVALID_HANDLE;
        MicaIoCompletionPacket pkt{};
        pkt.completionKey    = completionKey;
        pkt.overlappedVa     = overlappedVa;
        pkt.status           = status;
        pkt.bytesTransferred = bytesTransferred;
        return enqueuePacketLocked(hs->iocpSlot, pkt) ? 0u : 0xC000009Au;
    }

    // SSN 0xA4: Non-blocking attempt to dequeue next completion packet (caller handles timeout/wait loop!)
    // Returns 0 on packet popped, MICA_STATUS_PENDING if empty, MICA_STATUS_INVALID_HANDLE if closed.
    uint32_t tryRemoveCompletion(
        uint32_t callerPid,
        uint64_t iocpHandle,
        MicaIoCompletionPacket& outPkt
    ) noexcept {
        ScopedLock g(m_lock);
        auto* hs = lookupHandleLocked(callerPid, iocpHandle);
        if (!hs) return MICA_STATUS_INVALID_HANDLE;
        auto& q = m_iocps[hs->iocpSlot];
        if (q.count == 0u) return MICA_STATUS_PENDING;
        outPkt = q.queue[q.head];
        q.head = (q.head + 1u) % IOCP_QUEUE_CAP;
        --q.count;
        ++m_totalPacketsDequeued;
        return 0u;
    }

    // Record synchronous completion of an OVERLAPPED I/O and enqueue to associated IOCP (if any)
    void completeImmediateOverlapped(
        uint32_t ownerPid,
        uint64_t fileHandle,
        uint64_t overlappedVa,
        uint64_t hEvent,
        uint32_t status,
        uint32_t bytesTransferred
    ) noexcept {
        ScopedLock g(m_lock);
        ++m_totalAsyncIosSubmitted;
        ++m_totalAsyncIosCompleted;
        postAssocPacketLocked(ownerPid, fileHandle, overlappedVa, hEvent, status, bytesTransferred);
    }

    void noteEventSignaled() noexcept {
        ScopedLock g(m_lock);
        ++m_totalOverlappedEventsSignaled;
    }

    // Register a genuinely pending async IRP (e.g. OVERLAPPED ReadFile on empty NPFS Pipe!)
    uint32_t enqueuePendingIrp(
        uint32_t ownerPid,
        uint64_t ownerCr3,
        uint64_t fileHandle,
        uint64_t userBufVa,
        uint32_t reqLen,
        uint64_t overlappedVa,
        uint64_t hEvent
    ) noexcept {
        ScopedLock g(m_lock);
        for (size_t i = 0; i < MAX_PENDING_IRPS; ++i) {
            if (!m_pendingIrps[i].inUse) {
                m_pendingIrps[i].inUse        = true;
                m_pendingIrps[i].ownerPid     = ownerPid;
                m_pendingIrps[i].ownerCr3     = ownerCr3;
                m_pendingIrps[i].fileHandle   = fileHandle;
                m_pendingIrps[i].userBufVa    = userBufVa;
                m_pendingIrps[i].reqLen       = reqLen;
                m_pendingIrps[i].overlappedVa = overlappedVa;
                m_pendingIrps[i].hEvent       = hEvent;
                ++m_totalAsyncIosSubmitted;
                ++m_csqEnqueued;
                ++m_csqPendingNow;
                return MICA_STATUS_PENDING;
            }
        }
        return 0xC000009Au;
    }

    // Peek pending IRPs to test/complete on pipe activity (returns up to maxOut matching IRPs without removing yet)
    size_t snapshotPendingIrps(CompletedIrpNotification* outList, size_t maxOut) noexcept {
        ScopedLock g(m_lock);
        size_t n = 0;
        for (size_t i = 0; i < MAX_PENDING_IRPS && n < maxOut; ++i) {
            if (m_pendingIrps[i].inUse) {
                outList[n].ownerPid     = m_pendingIrps[i].ownerPid;
                outList[n].ownerCr3     = m_pendingIrps[i].ownerCr3;
                outList[n].fileHandle   = m_pendingIrps[i].fileHandle;
                outList[n].userBufVa    = m_pendingIrps[i].userBufVa;
                outList[n].reqLen       = m_pendingIrps[i].reqLen;
                outList[n].overlappedVa = m_pendingIrps[i].overlappedVa;
                outList[n].hEvent       = m_pendingIrps[i].hEvent;
                ++n;
            }
        }
        return n;
    }

    // Retire a specific pending IRP after data was transferred, posting IOCP completion packet!
    bool finishPendingIrp(
        uint32_t ownerPid,
        uint64_t fileHandle,
        uint64_t overlappedVa,
        uint32_t status,
        uint32_t bytesTransferred,
        uint64_t& outHEvent
    ) noexcept {
        ScopedLock g(m_lock);
        outHEvent = 0;
        for (size_t i = 0; i < MAX_PENDING_IRPS; ++i) {
            if (m_pendingIrps[i].inUse &&
                m_pendingIrps[i].ownerPid == ownerPid &&
                m_pendingIrps[i].fileHandle == fileHandle &&
                m_pendingIrps[i].overlappedVa == overlappedVa) {
                outHEvent = m_pendingIrps[i].hEvent;
                m_pendingIrps[i].inUse = false;
                ++m_totalAsyncIosCompleted;
                ++m_csqDequeued;
                if (m_csqPendingNow > 0u) --m_csqPendingNow;
                postAssocPacketLocked(ownerPid, fileHandle, overlappedVa, outHEvent, status, bytesTransferred);
                return true;
            }
        }
        return false;
    }

    // SSN 0xA6: CancelIoEx — pops matching pending IRPs for callerPid + fileHandle (+ optional overlappedVa)
    size_t cancelPendingIrps(
        uint32_t callerPid,
        uint64_t fileHandle,
        uint64_t overlappedVa,
        CompletedIrpNotification* outCancelled,
        size_t maxOut
    ) noexcept {
        ScopedLock g(m_lock);
        size_t n = 0;
        for (size_t i = 0; i < MAX_PENDING_IRPS; ++i) {
            auto& irp = m_pendingIrps[i];
            if (!irp.inUse || irp.ownerPid != callerPid || irp.fileHandle != fileHandle) continue;
            if (overlappedVa != 0ULL && irp.overlappedVa != overlappedVa) continue;
            if (n < maxOut) {
                outCancelled[n].ownerPid         = irp.ownerPid;
                outCancelled[n].ownerCr3         = irp.ownerCr3;
                outCancelled[n].fileHandle       = irp.fileHandle;
                outCancelled[n].overlappedVa     = irp.overlappedVa;
                outCancelled[n].hEvent           = irp.hEvent;
                outCancelled[n].status           = MICA_STATUS_CANCELLED;
                outCancelled[n].bytesTransferred = 0u;
            }
            postAssocPacketLocked(callerPid, fileHandle, irp.overlappedVa, irp.hEvent, MICA_STATUS_CANCELLED, 0u);
            irp.inUse = false;
            ++m_totalAsyncIosCancelled;
            ++m_csqCancelled;
            if (m_csqPendingNow > 0u) --m_csqPendingNow;
            ++n;
        }
        return n;
    }

    // Detach any IOCP association when a file or pipe handle is closed
    void detachHandleAssociation(uint32_t ownerPid, uint64_t fileOrPipeHandle) noexcept {
        ScopedLock g(m_lock);
        for (size_t i = 0; i < MAX_HANDLE_ASSOCS; ++i) {
            if (m_assocs[i].inUse &&
                m_assocs[i].ownerPid == ownerPid &&
                m_assocs[i].fileOrPipeHandle == fileOrPipeHandle) {
                uint32_t slot = m_assocs[i].iocpSlot;
                m_assocs[i].inUse = false;
                releaseIocpRefLocked(slot);
            }
        }
        for (size_t i = 0; i < MAX_PENDING_IRPS; ++i) {
            if (m_pendingIrps[i].inUse &&
                m_pendingIrps[i].ownerPid == ownerPid &&
                m_pendingIrps[i].fileHandle == fileOrPipeHandle) {
                m_pendingIrps[i].inUse = false;
                if (m_csqPendingNow > 0u) --m_csqPendingNow;
            }
        }
    }

    // Close an IOCP handle (wired from NtClose 0x0F)
    uint32_t closeIocpHandle(uint32_t callerPid, uint64_t handle) noexcept {
        ScopedLock g(m_lock);
        auto* hs = lookupHandleLocked(callerPid, handle);
        if (!hs) return MICA_STATUS_INVALID_HANDLE;
        uint32_t slot = hs->iocpSlot;
        hs->inUse = false;
        releaseIocpRefLocked(slot);
        return 0u;
    }

    // Zero-leak teardown on normal exit, cross-process kill, or crash isolation
    void cleanupProcessIo(uint32_t dyingPid) noexcept {
        ScopedLock g(m_lock);
        for (size_t i = 0; i < MAX_PENDING_IRPS; ++i) {
            if (m_pendingIrps[i].inUse && m_pendingIrps[i].ownerPid == dyingPid) {
                m_pendingIrps[i].inUse = false;
                if (m_csqPendingNow > 0u) --m_csqPendingNow;
            }
        }
        for (size_t i = 0; i < MAX_HANDLE_ASSOCS; ++i) {
            if (m_assocs[i].inUse && m_assocs[i].ownerPid == dyingPid) {
                uint32_t slot = m_assocs[i].iocpSlot;
                m_assocs[i].inUse = false;
                releaseIocpRefLocked(slot);
            }
        }
        for (size_t i = 0; i < MAX_IOCP_HANDLES; ++i) {
            if (m_handles[i].inUse && m_handles[i].ownerPid == dyingPid) {
                uint32_t slot = m_handles[i].iocpSlot;
                m_handles[i].inUse = false;
                releaseIocpRefLocked(slot);
            }
        }
    }

    // SSN 0xA7: Live telemetry snapshot
    MicaIoTelemetry getTelemetry() noexcept {
        ScopedLock g(m_lock);
        MicaIoTelemetry t{};
        for (size_t i = 0; i < MAX_IOCPS; ++i) if (m_iocps[i].inUse) ++t.activeIocps;
        for (size_t i = 0; i < MAX_IOCP_HANDLES; ++i) if (m_handles[i].inUse) ++t.activeIocpHandles;
        for (size_t i = 0; i < MAX_HANDLE_ASSOCS; ++i) if (m_assocs[i].inUse) ++t.activeHandleAssocs;
        for (size_t i = 0; i < MAX_PENDING_IRPS; ++i) if (m_pendingIrps[i].inUse) ++t.pendingAsyncIrps;
        t.totalIocpsCreated             = m_totalIocpsCreated;
        t.totalIocpsDestroyed           = m_totalIocpsDestroyed;
        t.totalPacketsPosted            = m_totalPacketsPosted;
        t.totalPacketsDequeued          = m_totalPacketsDequeued;
        t.totalAsyncIosSubmitted        = m_totalAsyncIosSubmitted;
        t.totalAsyncIosCompleted        = m_totalAsyncIosCompleted;
        t.totalAsyncIosCancelled        = m_totalAsyncIosCancelled;
        t.totalOverlappedEventsSignaled = m_totalOverlappedEventsSignaled;
        return t;
    }

    void getCsqLiveStats(uint32_t& outEnq, uint32_t& outDeq, uint32_t& outCancel, uint32_t& outPending) noexcept {
        ScopedLock g(m_lock);
        outEnq     = m_csqEnqueued;
        outDeq     = m_csqDequeued;
        outCancel  = m_csqCancelled;
        outPending = m_csqPendingNow;
    }
};

} // namespace micant::km::io_baremetal
