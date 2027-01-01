// ============================================================================
// MicaNT: Milestone 138 — Pillar 5: Memory Manager & HMB 2.0 Live Hot-Path
//         Executive Engine
//         (Live Win32 GetWriteWatch / ResetWriteWatch on Hardware PTE_DIRTY,
//          Live Win32 AWE Allocate/Map/FreeUserPhysicalPages Bank-Switching
//          with Zero-Leak PID Ownership & AP TLB Shootdown, Live Per-Process
//          Memory Partition Quota & NUMA Enforcement inside NtAllocateVirtualMemory)
// (include/micant/km/executive/mm_hotpath138_baremetal.hpp)
//
// Clean-Room ISO C++23. Zero Ring-0 FPU, zero dynamic PFN leaks.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <atomic>
#include "micant/shared/abi/mm_hotpath138.hpp"
#include "micant/km/executive/mm_baremetal.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::mm138 {

class BareMetalMmHotPath138Engine {
private:
    static constexpr size_t MAX_AWE_PAGES      = 128u;
    static constexpr size_t MAX_PARTITIONS     = 16u;
    static constexpr size_t MAX_PROC_BINDINGS  = 64u;

    struct AweOwnedPage {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t physAddr{0};
    };

    struct LivePartitionSlot {
        bool     inUse{false};
        uint32_t id{0};
        uint32_t ownerPid{0};
        uint32_t maxCommitPages{0};
        uint32_t committedPages{0};
        uint32_t preferredNumaNode{0};
    };

    struct ProcPartitionBind {
        bool     inUse{false};
        uint32_t pid{0};
        uint32_t partitionId{0};
    };

    // 1. Live Write-Watch Telemetry
    std::atomic<uint32_t> m_wwQueriesTotal{0};
    std::atomic<uint32_t> m_wwResetsTotal{0};
    std::atomic<uint32_t> m_wwDirtyPagesReported{0};
    uint32_t              m_wwLastDirtyCount{0};

    // 2. Live AWE Physical Page Ownership
    AweOwnedPage          m_awePages[MAX_AWE_PAGES]{};
    uint32_t              m_awePagesActive{0};
    std::atomic<uint32_t> m_awePagesAllocatedTotal{0};
    std::atomic<uint32_t> m_awePagesFreedTotal{0};
    std::atomic<uint32_t> m_aweMapsTotal{0};
    std::atomic<uint32_t> m_aweUnmapsTotal{0};

    // 3. Live Process Memory Partitions
    LivePartitionSlot     m_partitions[MAX_PARTITIONS]{};
    ProcPartitionBind     m_procBinds[MAX_PROC_BINDINGS]{};
    uint32_t              m_nextPartId{1u};
    uint32_t              m_partitionsActive{0};
    std::atomic<uint32_t> m_partitionsCreated{0};
    std::atomic<uint32_t> m_quotaRejections{0};
    std::atomic<uint32_t> m_numaNode1Allocs{0};

    mutable volatile uint32_t m_lock{0};

    uint64_t lockIrqSave() const noexcept {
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

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static void shootdownTlb() noexcept {
        (void)micant::km::smp_baremetal::BareMetalSmpEngine::get().broadcastTlbShootdownToAps();
    }

public:
    static BareMetalMmHotPath138Engine& get() noexcept {
        static BareMetalMmHotPath138Engine s_instance;
        return s_instance;
    }

    // ------------------------------------------------------------------------
    // 1. Live Win32 MEM_WRITE_WATCH (GetWriteWatch / ResetWriteWatch)
    // ------------------------------------------------------------------------
    uint32_t getWriteWatch(
        uint64_t cr3Phys,
        const micant::km::mm_baremetal::BareMetalVadTable& vadTbl,
        uint32_t flags,
        uint64_t baseVa,
        uint64_t regionSize,
        uint64_t* outAddrs,
        uint64_t& inOutCount,
        uint32_t& outGranularity
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        outGranularity = static_cast<uint32_t>(PAGE_SIZE_4KB);
        if (cr3Phys == 0ULL || baseVa < USER_SPACE_MIN || regionSize == 0ULL || !outAddrs) {
            return 0xC000000Du; // STATUS_INVALID_PARAMETER
        }
        uint64_t startVa = baseVa & ~PAGE_MASK_4KB;
        uint64_t endVa   = (baseVa + regionSize + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        const auto* vad  = vadTbl.findVad(startVa);
        if (!vad || !vad->isWriteWatch || endVa > vad->endVa) {
            return 0xC000000Du;
        }
        bool doReset = (flags & micant::abi::MICA_WW138_FLAG_RESET) != 0u;
        uint64_t maxOut = inOutCount;
        uint64_t found  = 0ULL;
        bool anyCleared = false;
        for (uint64_t va = startVa; va < endVa; va += PAGE_SIZE_4KB) {
            bool dirty = BareMetalPaging::queryAndResetPteDirtyBit(cr3Phys, va, doReset);
            if (dirty) {
                if (found < maxOut) {
                    outAddrs[found] = va;
                }
                found++;
                if (doReset) anyCleared = true;
            }
        }
        if (anyCleared) {
            shootdownTlb();
            m_wwResetsTotal.fetch_add(1u, std::memory_order_relaxed);
        }
        inOutCount = (found < maxOut) ? found : maxOut;
        m_wwQueriesTotal.fetch_add(1u, std::memory_order_relaxed);
        m_wwDirtyPagesReported.fetch_add(static_cast<uint32_t>(inOutCount), std::memory_order_relaxed);
        m_wwLastDirtyCount = static_cast<uint32_t>(inOutCount);
        return 0u;
    }

    uint32_t resetWriteWatch(
        uint64_t cr3Phys,
        const micant::km::mm_baremetal::BareMetalVadTable& vadTbl,
        uint64_t baseVa,
        uint64_t regionSize
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        if (cr3Phys == 0ULL || baseVa < USER_SPACE_MIN || regionSize == 0ULL) return 0xC000000Du;
        uint64_t startVa = baseVa & ~PAGE_MASK_4KB;
        uint64_t endVa   = (baseVa + regionSize + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        const auto* vad  = vadTbl.findVad(startVa);
        if (!vad || !vad->isWriteWatch || endVa > vad->endVa) return 0xC000000Du;
        bool anyCleared = false;
        for (uint64_t va = startVa; va < endVa; va += PAGE_SIZE_4KB) {
            if (BareMetalPaging::queryAndResetPteDirtyBit(cr3Phys, va, true)) anyCleared = true;
        }
        if (anyCleared) shootdownTlb();
        m_wwResetsTotal.fetch_add(1u, std::memory_order_relaxed);
        return 0u;
    }

    // ------------------------------------------------------------------------
    // 2. Live Win32 AWE (AllocateUserPhysicalPages / MapUserPhysicalPages / FreeUserPhysicalPages)
    // ------------------------------------------------------------------------
    uint32_t allocateUserPhysicalPages(
        uint32_t ownerPid,
        uint32_t preferredNode,
        uint64_t& inOutCount,
        uint64_t* outPfns
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        if (inOutCount == 0ULL || inOutCount > 32ULL || !outPfns) return 0xC000000Du;
        uint64_t req = inOutCount;
        uint64_t got = 0ULL;
        for (uint64_t k = 0ULL; k < req; ++k) {
            uint32_t actualNode = 0u;
            uint64_t phys = (preferredNode != 0xFFFFFFFFu)
                          ? BareMetalPfnAllocator::get().allocatePageForNode(preferredNode, &actualNode)
                          : BareMetalPfnAllocator::get().allocatePage();
            if (phys == 0ULL) break;
            std::memset(reinterpret_cast<void*>(phys), 0, PAGE_SIZE_4KB);

            uint64_t fl = lockIrqSave();
            bool stored = false;
            for (size_t i = 0u; i < MAX_AWE_PAGES; ++i) {
                if (!m_awePages[i].inUse) {
                    m_awePages[i] = AweOwnedPage{ true, ownerPid, phys };
                    m_awePagesActive++;
                    m_awePagesAllocatedTotal.fetch_add(1u, std::memory_order_relaxed);
                    stored = true;
                    break;
                }
            }
            unlockIrqRestore(fl);
            if (!stored) {
                BareMetalPfnAllocator::get().freePage(phys);
                break;
            }
            outPfns[got++] = (phys >> PAGE_SHIFT_4KB);
        }
        inOutCount = got;
        return (got > 0ULL) ? 0u : 0xC0000017u;
    }

    uint32_t mapUserPhysicalPages(
        uint32_t ownerPid,
        uint64_t cr3Phys,
        const micant::km::mm_baremetal::BareMetalVadTable& vadTbl,
        uint64_t baseVa,
        uint64_t pageCount,
        const uint64_t* pfns, // nullptr => unmap window!
        uint32_t& outMapped
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        outMapped = 0u;
        if (cr3Phys == 0ULL || baseVa < USER_SPACE_MIN || pageCount == 0ULL || pageCount > 32ULL) {
            return 0xC000000Du;
        }
        uint64_t startVa = baseVa & ~PAGE_MASK_4KB;
        uint64_t endVa   = startVa + (pageCount * PAGE_SIZE_4KB);
        const auto* vad  = vadTbl.findVad(startVa);
        if (!vad || !vad->isPhysicalAwe || endVa > vad->endVa) {
            return 0xC000000Du;
        }

        if (!pfns) {
            for (uint64_t i = 0ULL; i < pageCount; ++i) {
                BareMetalPaging::unmapVirtualPage(cr3Phys, startVa + i * PAGE_SIZE_4KB, false);
                outMapped++;
            }
            shootdownTlb();
            m_aweUnmapsTotal.fetch_add(1u, std::memory_order_relaxed);
            return 0u;
        }

        // Verify ownership of ALL requested PFNs before modifying any PTEs!
        uint64_t physList[32]{};
        {
            uint64_t fl = lockIrqSave();
            for (uint64_t k = 0ULL; k < pageCount; ++k) {
                uint64_t wantPhys = pfns[k] << PAGE_SHIFT_4KB;
                bool owned = false;
                for (size_t i = 0u; i < MAX_AWE_PAGES; ++i) {
                    if (m_awePages[i].inUse && m_awePages[i].ownerPid == ownerPid &&
                        m_awePages[i].physAddr == wantPhys) {
                        owned = true;
                        break;
                    }
                }
                if (!owned) {
                    unlockIrqRestore(fl);
                    return 0xC0000022u; // STATUS_ACCESS_DENIED
                }
                physList[k] = wantPhys;
            }
            unlockIrqRestore(fl);
        }

        // Map with PTE_SHARED_SECTION so destroyProcessPml4/VirtualFree never double-free AWE PFNs!
        const uint64_t aweFlags = PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE | PTE_SHARED_SECTION;
        for (uint64_t k = 0ULL; k < pageCount; ++k) {
            uint64_t va = startVa + (k * PAGE_SIZE_4KB);
            if (!BareMetalPaging::mapVirtualPage(cr3Phys, va, physList[k], aweFlags)) {
                return 0xC0000017u;
            }
            outMapped++;
        }
        shootdownTlb();
        m_aweMapsTotal.fetch_add(1u, std::memory_order_relaxed);
        return 0u;
    }

    uint32_t freeUserPhysicalPages(
        uint32_t ownerPid,
        uint64_t& inOutCount,
        const uint64_t* pfns
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        if (inOutCount == 0ULL || inOutCount > 32ULL || !pfns) return 0xC000000Du;
        uint64_t toFree[32]{};
        uint64_t freed = 0ULL;
        {
            uint64_t fl = lockIrqSave();
            for (uint64_t k = 0ULL; k < inOutCount; ++k) {
                uint64_t wantPhys = pfns[k] << PAGE_SHIFT_4KB;
                for (size_t i = 0u; i < MAX_AWE_PAGES; ++i) {
                    if (m_awePages[i].inUse && m_awePages[i].ownerPid == ownerPid &&
                        m_awePages[i].physAddr == wantPhys) {
                        toFree[freed++] = wantPhys;
                        m_awePages[i] = AweOwnedPage{};
                        if (m_awePagesActive > 0u) m_awePagesActive--;
                        m_awePagesFreedTotal.fetch_add(1u, std::memory_order_relaxed);
                        break;
                    }
                }
            }
            unlockIrqRestore(fl);
        }
        for (uint64_t k = 0ULL; k < freed; ++k) {
            BareMetalPfnAllocator::get().freePage(toFree[k]);
        }
        inOutCount = freed;
        return 0u;
    }

    // ------------------------------------------------------------------------
    // 3. Live Per-Process Memory Partitions (Wired into NtAllocateVirtualMemory!)
    // ------------------------------------------------------------------------
    uint32_t createPartition(uint32_t ownerPid, uint32_t maxCommitPages, uint32_t preferredNode, uint32_t& outPartId) noexcept {
        outPartId = 0u;
        if (maxCommitPages == 0u) return 0xC000000Du;
        uint64_t fl = lockIrqSave();
        for (size_t i = 0u; i < MAX_PARTITIONS; ++i) {
            if (!m_partitions[i].inUse) {
                uint32_t id = m_nextPartId++;
                m_partitions[i] = LivePartitionSlot{ true, id, ownerPid, maxCommitPages, 0u, preferredNode };
                m_partitionsActive++;
                m_partitionsCreated.fetch_add(1u, std::memory_order_relaxed);
                outPartId = id;
                unlockIrqRestore(fl);
                return 0u;
            }
        }
        unlockIrqRestore(fl);
        return 0xC000009Au;
    }

    uint32_t attachProcessToPartition(uint32_t pid, uint32_t partId) noexcept {
        uint64_t fl = lockIrqSave();
        bool exists = false;
        for (size_t i = 0u; i < MAX_PARTITIONS; ++i) {
            if (m_partitions[i].inUse && m_partitions[i].id == partId) { exists = true; break; }
        }
        if (!exists) { unlockIrqRestore(fl); return 0xC0000034u; }
        int freeIdx = -1;
        for (size_t i = 0u; i < MAX_PROC_BINDINGS; ++i) {
            if (m_procBinds[i].inUse && m_procBinds[i].pid == pid) {
                m_procBinds[i].partitionId = partId;
                unlockIrqRestore(fl);
                return 0u;
            }
            if (!m_procBinds[i].inUse && freeIdx < 0) freeIdx = static_cast<int>(i);
        }
        if (freeIdx < 0) { unlockIrqRestore(fl); return 0xC000009Au; }
        m_procBinds[freeIdx] = ProcPartitionBind{ true, pid, partId };
        unlockIrqRestore(fl);
        return 0u;
    }

    void detachProcessFromPartition(uint32_t pid) noexcept {
        uint64_t fl = lockIrqSave();
        for (size_t i = 0u; i < MAX_PROC_BINDINGS; ++i) {
            if (m_procBinds[i].inUse && m_procBinds[i].pid == pid) {
                m_procBinds[i] = ProcPartitionBind{};
            }
        }
        unlockIrqRestore(fl);
    }

    uint32_t destroyPartition(uint32_t partId) noexcept {
        uint64_t fl = lockIrqSave();
        for (size_t i = 0u; i < MAX_PROC_BINDINGS; ++i) {
            if (m_procBinds[i].inUse && m_procBinds[i].partitionId == partId) {
                m_procBinds[i] = ProcPartitionBind{};
            }
        }
        for (size_t i = 0u; i < MAX_PARTITIONS; ++i) {
            if (m_partitions[i].inUse && m_partitions[i].id == partId) {
                m_partitions[i] = LivePartitionSlot{};
                if (m_partitionsActive > 0u) m_partitionsActive--;
                unlockIrqRestore(fl);
                return 0u;
            }
        }
        unlockIrqRestore(fl);
        return 0xC0000034u;
    }

    /**
     * @brief Called directly inside live NtAllocateVirtualMemory (0x18)!
     *        Returns 0 (allow) or MICA_MM138_STATUS_COMMIT_LIMIT (0xC000012D) when over partition quota.
     *        Outputs partition's preferred NUMA node (or 0xFFFFFFFF if process is not partitioned).
     */
    uint32_t chargeProcessCommit(uint32_t pid, uint32_t pages, uint32_t& outPreferredNode, bool& outWasCharged) noexcept {
        outPreferredNode = 0xFFFFFFFFu;
        outWasCharged    = false;
        if (pid <= 4u || pages == 0u) return 0u;
        uint64_t fl = lockIrqSave();
        uint32_t partId = 0u;
        for (size_t i = 0u; i < MAX_PROC_BINDINGS; ++i) {
            if (m_procBinds[i].inUse && m_procBinds[i].pid == pid) {
                partId = m_procBinds[i].partitionId;
                break;
            }
        }
        if (partId == 0u) { unlockIrqRestore(fl); return 0u; }
        for (size_t i = 0u; i < MAX_PARTITIONS; ++i) {
            if (m_partitions[i].inUse && m_partitions[i].id == partId) {
                if (m_partitions[i].committedPages + pages > m_partitions[i].maxCommitPages) {
                    m_quotaRejections.fetch_add(1u, std::memory_order_relaxed);
                    unlockIrqRestore(fl);
                    return micant::abi::MICA_MM138_STATUS_COMMIT_LIMIT;
                }
                m_partitions[i].committedPages += pages;
                outPreferredNode = m_partitions[i].preferredNumaNode;
                outWasCharged    = true;
                if (outPreferredNode == 1u) m_numaNode1Allocs.fetch_add(1u, std::memory_order_relaxed);
                unlockIrqRestore(fl);
                return 0u;
            }
        }
        unlockIrqRestore(fl);
        return 0u;
    }

    void releaseProcessCommit(uint32_t pid, uint32_t pages) noexcept {
        if (pid <= 4u || pages == 0u) return;
        uint64_t fl = lockIrqSave();
        uint32_t partId = 0u;
        for (size_t i = 0u; i < MAX_PROC_BINDINGS; ++i) {
            if (m_procBinds[i].inUse && m_procBinds[i].pid == pid) {
                partId = m_procBinds[i].partitionId;
                break;
            }
        }
        if (partId != 0u) {
            for (size_t i = 0u; i < MAX_PARTITIONS; ++i) {
                if (m_partitions[i].inUse && m_partitions[i].id == partId) {
                    m_partitions[i].committedPages = (m_partitions[i].committedPages >= pages)
                                                   ? (m_partitions[i].committedPages - pages) : 0u;
                    break;
                }
            }
        }
        unlockIrqRestore(fl);
    }

    /**
     * @brief Zero-leak per-process cleanup called on process exit / termination!
     */
    void cleanupProcess(uint32_t pid) noexcept {
        if (pid <= 4u) return;
        uint64_t toFree[MAX_AWE_PAGES]{};
        size_t nFree = 0u;
        {
            uint64_t fl = lockIrqSave();
            for (size_t i = 0u; i < MAX_AWE_PAGES; ++i) {
                if (m_awePages[i].inUse && m_awePages[i].ownerPid == pid) {
                    toFree[nFree++] = m_awePages[i].physAddr;
                    m_awePages[i] = AweOwnedPage{};
                    if (m_awePagesActive > 0u) m_awePagesActive--;
                    m_awePagesFreedTotal.fetch_add(1u, std::memory_order_relaxed);
                }
            }
            for (size_t i = 0u; i < MAX_PROC_BINDINGS; ++i) {
                if (m_procBinds[i].inUse && m_procBinds[i].pid == pid) {
                    m_procBinds[i] = ProcPartitionBind{};
                }
            }
            for (size_t i = 0u; i < MAX_PARTITIONS; ++i) {
                if (m_partitions[i].inUse && m_partitions[i].ownerPid == pid) {
                    m_partitions[i] = LivePartitionSlot{};
                    if (m_partitionsActive > 0u) m_partitionsActive--;
                }
            }
            unlockIrqRestore(fl);
        }
        for (size_t k = 0u; k < nFree; ++k) {
            micant::km::mm_baremetal::BareMetalPfnAllocator::get().freePage(toFree[k]);
        }
    }

    // Accessors
    [[nodiscard]] uint32_t getWwQueriesTotal() const noexcept       { return m_wwQueriesTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getWwResetsTotal() const noexcept        { return m_wwResetsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getWwDirtyPagesReported() const noexcept { return m_wwDirtyPagesReported.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getWwLastDirtyCount() const noexcept     { return m_wwLastDirtyCount; }
    [[nodiscard]] uint32_t getAwePagesActive() const noexcept       { return m_awePagesActive; }
    [[nodiscard]] uint32_t getAwePagesAllocated() const noexcept    { return m_awePagesAllocatedTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getAwePagesFreed() const noexcept        { return m_awePagesFreedTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getAweMapsTotal() const noexcept         { return m_aweMapsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getAweUnmapsTotal() const noexcept       { return m_aweUnmapsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getPartitionsActive() const noexcept     { return m_partitionsActive; }
    [[nodiscard]] uint32_t getPartitionsCreated() const noexcept    { return m_partitionsCreated.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getQuotaRejections() const noexcept      { return m_quotaRejections.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getNumaNode1Allocs() const noexcept      { return m_numaNode1Allocs.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getTotalCommittedPagesNow() const noexcept {
        uint64_t fl = lockIrqSave();
        uint32_t sum = 0u;
        for (size_t i = 0u; i < MAX_PARTITIONS; ++i) {
            if (m_partitions[i].inUse) sum += m_partitions[i].committedPages;
        }
        unlockIrqRestore(fl);
        return sum;
    }
};

} // namespace micant::km::mm138
