#pragma once
/**
 * @file ioring_vm_theme83_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 Windows 11 IoRing (Async SQE/CQE Batch I/O),
 *        Extended Virtual Memory Placeholder Telemetry, UxTheme Visual-Style Engine
 *        & ShCore Per-Process DPI Awareness Executive (Milestone 83).
 *
 * Provides:
 *   1. Authentic Windows 11 IoRing Executive (handle tag 0x7C000000):
 *        - Per-PID HIORING queue objects supporting IORING_VERSION_1..3 (300)
 *        - Submission Queue (SQ) & Completion Queue (CQ) ring buffers
 *        - Registered file handle tables & registered buffer tables
 *        - Optional live Ob completion Event handle signaled on SubmitIoRing
 *        - Lock-free SQ drain so NTFS 3.1 DMA executes OUTSIDE m_lock
 *   2. Extended Virtual Memory Placeholder & Offer/Reclaim/Discard telemetry counters
 *   3. Authentic UxTheme Visual-Style Engine (handle tag 0x7E000000):
 *        - Per-PID HTHEME handles with class name, DPI scaling, colors, metrics & part sizes
 *   4. Authentic ShCore Per-PID DPI Awareness state (single-set E_ACCESSDENIED semantics)
 *   5. 4-point Process Exit / Crash Auto-Reclamation (0 leaked handles)
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/ioring_vm_theme83.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::ioring_vm_theme83_baremetal {

class BareMetalIoRingVmTheme83Engine {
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

    static constexpr size_t MAX_IORINGS     = 16u;
    static constexpr size_t MAX_SQ_ENTRIES  = 16u;
    static constexpr size_t MAX_CQ_ENTRIES  = 32u;
    static constexpr size_t MAX_REG_FILES   = 8u;
    static constexpr size_t MAX_REG_BUFFERS = 8u;
    static constexpr size_t MAX_THEMES      = 32u;
    static constexpr size_t MAX_DPI_PROCS   = 32u;

    static constexpr uint32_t HR_OK                     = 0x00000000u;
    static constexpr uint32_t HR_FALSE                  = 0x00000001u;
    static constexpr uint32_t HR_E_INVALIDARG           = 0x80070057u;
    static constexpr uint32_t HR_E_HANDLE               = 0x80070006u;
    static constexpr uint32_t HR_E_ACCESSDENIED         = 0x80070005u;
    static constexpr uint32_t HR_E_OUTOFMEMORY          = 0x8007000Eu;
    static constexpr uint32_t HR_IORING_SQ_FULL         = 0x80460004u;
    static constexpr uint32_t HR_IORING_UNKNOWN_VER     = 0x80460003u;

    struct RegBufferSlot {
        uint64_t addr;
        uint32_t length;
        uint32_t pad;
    };

    struct IoRingSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t version;
        uint32_t reqFlags;
        uint32_t advFlags;
        uint32_t sqCap;
        uint32_t cqCap;
        uint64_t completionEvent;
        uint64_t regFiles[MAX_REG_FILES];
        uint32_t regFileCount;
        RegBufferSlot regBufs[MAX_REG_BUFFERS];
        uint32_t regBufCount;
        micant::abi::MicaIoRingSqeWire sq[MAX_SQ_ENTRIES];
        uint32_t sqCount;
        micant::abi::MicaIoRingCqe cq[MAX_CQ_ENTRIES];
        uint32_t cqHead;
        uint32_t cqTail;
        uint32_t cqCount;
    };

    struct ThemeSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint64_t hwnd;
        uint32_t dpi;
        char     className[64];
    };

    struct PidDpiSlot {
        bool     inUse;
        uint32_t pid;
        uint32_t awareness;
    };

    static BareMetalIoRingVmTheme83Engine& get() noexcept {
        static BareMetalIoRingVmTheme83Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        if (m_initialized) return;
        std::memset(m_rings, 0, sizeof(m_rings));
        std::memset(m_themes, 0, sizeof(m_themes));
        std::memset(m_pidDpi, 0, sizeof(m_pidDpi));
        m_nextIoRingId = 1u;
        m_nextThemeId  = 1u;

        m_ioRingsCreated         = 0u;
        m_ioRingsActive          = 0u;
        m_ioRingsReclaimed       = 0u;
        m_ioRingSqesSubmitted    = 0u;
        m_ioRingCqesCompleted    = 0u;
        m_ioRingBytesTransferred = 0u;
        m_vmPlaceholdersCreated  = 0u;
        m_vmPlaceholdersSplit    = 0u;
        m_vmPlaceholdersCoalesced = 0u;
        m_vmPlaceholdersReplaced = 0u;
        m_vmMapView3Count        = 0u;
        m_vmOfferedPages         = 0u;
        m_vmReclaimedPages       = 0u;
        m_vmDiscardedPages       = 0u;
        m_themesOpened           = 0u;
        m_themesActive           = 0u;
        m_themesReclaimed        = 0u;
        m_themeDrawsTotal        = 0u;
        m_apOpsTotal             = 0u;
        m_initialized            = true;
    }

    void noteApOp() noexcept                { __atomic_add_fetch(&m_apOpsTotal, 1u, __ATOMIC_RELAXED); }
    void noteVmPlaceholderCreated() noexcept   { __atomic_add_fetch(&m_vmPlaceholdersCreated, 1u, __ATOMIC_RELAXED); }
    void noteVmPlaceholderSplit() noexcept     { __atomic_add_fetch(&m_vmPlaceholdersSplit, 1u, __ATOMIC_RELAXED); }
    void noteVmPlaceholderCoalesced() noexcept { __atomic_add_fetch(&m_vmPlaceholdersCoalesced, 1u, __ATOMIC_RELAXED); }
    void noteVmPlaceholderReplaced() noexcept  { __atomic_add_fetch(&m_vmPlaceholdersReplaced, 1u, __ATOMIC_RELAXED); }
    void noteVmMapView3() noexcept             { __atomic_add_fetch(&m_vmMapView3Count, 1u, __ATOMIC_RELAXED); }
    void noteVmOffered(uint32_t pages) noexcept   { __atomic_add_fetch(&m_vmOfferedPages, pages, __ATOMIC_RELAXED); }
    void noteVmReclaimed(uint32_t pages) noexcept { __atomic_add_fetch(&m_vmReclaimedPages, pages, __ATOMIC_RELAXED); }
    void noteVmDiscarded(uint32_t pages) noexcept { __atomic_add_fetch(&m_vmDiscardedPages, pages, __ATOMIC_RELAXED); }

    // ========================================================================
    // 1. Windows 11 IoRing Executive (Handle Tag 0x7C000000)
    // ========================================================================

    static void queryCaps(micant::abi::MicaIoRingCaps& out) noexcept {
        out.maxVersion             = micant::abi::MICA_IORING_VERSION_3; // 300
        out.maxSubmissionQueueSize = 64u;
        out.maxCompletionQueueSize = 128u;
        out.featureFlags           = micant::abi::MICA_IORING_FEAT_SET_EVENT; // 2
    }

    uint32_t createIoRing(
        uint32_t pid, uint32_t version, uint32_t reqFlags, uint32_t advFlags,
        uint32_t sqSize, uint32_t cqSize, uint64_t& outHandle
    ) noexcept {
        outHandle = 0ULL;
        if (version != micant::abi::MICA_IORING_VERSION_1 &&
            version != micant::abi::MICA_IORING_VERSION_2 &&
            version != micant::abi::MICA_IORING_VERSION_3) {
            return HR_IORING_UNKNOWN_VER;
        }
        if (reqFlags != 0u) return HR_E_INVALIDARG;
        if (sqSize == 0u) sqSize = 16u;
        if (sqSize > MAX_SQ_ENTRIES) sqSize = static_cast<uint32_t>(MAX_SQ_ENTRIES);
        if (cqSize == 0u) cqSize = 32u;
        if (cqSize < sqSize) cqSize = sqSize;
        if (cqSize > MAX_CQ_ENTRIES) cqSize = static_cast<uint32_t>(MAX_CQ_ENTRIES);

        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_IORINGS; ++i) {
            if (!m_rings[i].inUse) {
                auto& r = m_rings[i];
                std::memset(&r, 0, sizeof(r));
                r.inUse    = true;
                r.handle   = micant::abi::MICA_IORING_HANDLE_TAG | static_cast<uint64_t>(m_nextIoRingId++);
                r.ownerPid = pid;
                r.version  = version;
                r.reqFlags = reqFlags;
                r.advFlags = advFlags;
                r.sqCap    = sqSize;
                r.cqCap    = cqSize;
                m_ioRingsCreated++;
                m_ioRingsActive++;
                outHandle = r.handle;
                return HR_OK;
            }
        }
        return HR_E_OUTOFMEMORY;
    }

    uint32_t getInfo(uint32_t pid, uint64_t handle, micant::abi::MicaIoRingInfo& out) noexcept {
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r) return HR_E_HANDLE;
        out.ioRingVersion       = r->version;
        out.requiredFlags       = r->reqFlags;
        out.advisoryFlags       = r->advFlags;
        out.submissionQueueSize = r->sqCap;
        out.completionQueueSize = r->cqCap;
        return HR_OK;
    }

    uint32_t setCompletionEvent(uint32_t pid, uint64_t handle, uint64_t hEvent) noexcept {
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r) return HR_E_HANDLE;
        r->completionEvent = hEvent;
        return HR_OK;
    }

    uint32_t queueSqe(uint32_t pid, uint64_t handle, const micant::abi::MicaIoRingSqeWire& sqe) noexcept {
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r) return HR_E_HANDLE;
        if (r->sqCount >= r->sqCap || r->sqCount >= MAX_SQ_ENTRIES) return HR_IORING_SQ_FULL;
        r->sq[r->sqCount++] = sqe;
        return HR_OK;
    }

    uint32_t drainSqForSubmit(
        uint32_t pid, uint64_t handle,
        micant::abi::MicaIoRingSqeWire* outSqes, uint32_t maxSqes,
        uint32_t& outCount, uint64_t& outCompletionEvent
    ) noexcept {
        outCount = 0u;
        outCompletionEvent = 0ULL;
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r) return HR_E_HANDLE;
        uint32_t n = (r->sqCount < maxSqes) ? r->sqCount : maxSqes;
        for (uint32_t i = 0; i < n; ++i) outSqes[i] = r->sq[i];
        r->sqCount = 0u;
        outCount = n;
        outCompletionEvent = r->completionEvent;
        m_ioRingSqesSubmitted += n;
        return HR_OK;
    }

    uint32_t registerFiles(uint32_t pid, uint64_t handle, const uint64_t* fileHandles, uint32_t count) noexcept {
        if (count > MAX_REG_FILES) return HR_E_INVALIDARG;
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r) return HR_E_HANDLE;
        r->regFileCount = count;
        for (uint32_t i = 0; i < count; ++i) r->regFiles[i] = fileHandles[i];
        return HR_OK;
    }

    uint32_t registerBuffers(
        uint32_t pid, uint64_t handle,
        const uint64_t* addrs, const uint32_t* lens, uint32_t count
    ) noexcept {
        if (count > MAX_REG_BUFFERS) return HR_E_INVALIDARG;
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r) return HR_E_HANDLE;
        r->regBufCount = count;
        for (uint32_t i = 0; i < count; ++i) {
            r->regBufs[i].addr   = addrs[i];
            r->regBufs[i].length = lens[i];
        }
        return HR_OK;
    }

    bool resolveFileRef(uint32_t pid, uint64_t handle, uint32_t refKind, uint64_t refVal, uint64_t& outRaw) noexcept {
        outRaw = 0ULL;
        if (refKind == micant::abi::MICA_IORING_REF_RAW) {
            outRaw = refVal;
            return outRaw != 0ULL;
        }
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r || refVal >= r->regFileCount) return false;
        outRaw = r->regFiles[refVal];
        return outRaw != 0ULL;
    }

    bool resolveBufRef(
        uint32_t pid, uint64_t handle,
        uint32_t refKind, uint64_t refVal, uint32_t bufOffset, uint32_t len,
        uint64_t& outVa
    ) noexcept {
        outVa = 0ULL;
        if (refKind == micant::abi::MICA_IORING_REF_RAW) {
            outVa = refVal;
            return outVa != 0ULL;
        }
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r || refVal >= r->regBufCount) return false;
        const auto& b = r->regBufs[refVal];
        if (b.addr == 0ULL || bufOffset > b.length || len > (b.length - bufOffset)) return false;
        outVa = b.addr + static_cast<uint64_t>(bufOffset);
        return true;
    }

    void pushCqe(uint32_t pid, uint64_t handle, const micant::abi::MicaIoRingCqe& cqe, uint32_t bytesXfer) noexcept {
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r) return;
        if (r->cqCount < MAX_CQ_ENTRIES) {
            r->cq[r->cqTail] = cqe;
            r->cqTail = (r->cqTail + 1u) % static_cast<uint32_t>(MAX_CQ_ENTRIES);
            r->cqCount++;
        }
        m_ioRingCqesCompleted++;
        m_ioRingBytesTransferred += bytesXfer;
    }

    uint32_t popCqe(uint32_t pid, uint64_t handle, micant::abi::MicaIoRingCqe& outCqe) noexcept {
        std::memset(&outCqe, 0, sizeof(outCqe));
        IrqTicketGuard g(m_lock);
        auto* r = findRingLocked(pid, handle);
        if (!r) return HR_E_HANDLE;
        if (r->cqCount == 0u) return HR_FALSE; // S_FALSE: no CQE pending
        outCqe = r->cq[r->cqHead];
        r->cqHead = (r->cqHead + 1u) % static_cast<uint32_t>(MAX_CQ_ENTRIES);
        r->cqCount--;
        return HR_OK;
    }

    bool closeIoRing(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_IORING_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_IORINGS; ++i) {
            if (m_rings[i].inUse && m_rings[i].handle == handle &&
                (pid == 4u || m_rings[i].ownerPid == pid)) {
                m_rings[i] = IoRingSlot{};
                if (m_ioRingsActive > 0u) m_ioRingsActive--;
                return true;
            }
        }
        return false;
    }

    // ========================================================================
    // 2. UxTheme Visual-Style Engine (Handle Tag 0x7E000000)
    // ========================================================================

    uint32_t openTheme(uint32_t pid, uint64_t hwnd, const char* className, uint32_t dpi, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        if (!className || className[0] == '\0') return HR_E_INVALIDARG;
        if (dpi == 0u) dpi = 96u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_THEMES; ++i) {
            if (!m_themes[i].inUse) {
                auto& t = m_themes[i];
                std::memset(&t, 0, sizeof(t));
                t.inUse    = true;
                t.handle   = micant::abi::MICA_HTHEME_HANDLE_TAG | static_cast<uint64_t>(m_nextThemeId++);
                t.ownerPid = pid;
                t.hwnd     = hwnd;
                t.dpi      = dpi;
                size_t k = 0;
                while (className[k] && k + 1 < sizeof(t.className)) {
                    t.className[k] = className[k];
                    ++k;
                }
                t.className[k] = '\0';
                m_themesOpened++;
                m_themesActive++;
                outHandle = t.handle;
                return HR_OK;
            }
        }
        return HR_E_OUTOFMEMORY;
    }

    bool closeTheme(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_HTHEME_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_THEMES; ++i) {
            if (m_themes[i].inUse && m_themes[i].handle == handle &&
                (pid == 4u || m_themes[i].ownerPid == pid)) {
                m_themes[i] = ThemeSlot{};
                if (m_themesActive > 0u) m_themesActive--;
                return true;
            }
        }
        return false;
    }

    // queryKind: 0=GetThemeColor, 1=GetThemeMetric, 2=GetThemePartSize
    uint32_t queryTheme(
        uint32_t pid, uint64_t handle, uint32_t queryKind,
        uint32_t partId, uint32_t stateId, uint32_t propId, uint32_t& outVal
    ) noexcept {
        outVal = 0u;
        IrqTicketGuard g(m_lock);
        const ThemeSlot* t = findThemeLocked(pid, handle);
        if (!t) return HR_E_HANDLE;
        uint32_t dpi = t->dpi ? t->dpi : 96u;
        if (queryKind == 0u) { // GetThemeColor (COLORREF 0x00BBGGRR)
            if (propId == 3803u) { // TMT_TEXTCOLOR
                outVal = (stateId == 4u) ? 0x008A8A8Au : 0x001B1B1Bu;
            } else if (propId == 3802u) { // TMT_FILLCOLOR
                outVal = (stateId == 2u) ? 0x00F0ECEAu : 0x00F9F9F9u;
            } else if (propId == 3801u) { // TMT_BORDERCOLOR
                outVal = 0x00C8C8C8u;
            } else {
                outVal = 0x00E6D8ADu; // Mica Aero accent fallback
            }
            return HR_OK;
        }
        if (queryKind == 1u) { // GetThemeMetric
            uint32_t base = 16u;
            if (propId == 2403u)      base = 1u;   // TMT_BORDERSIZE
            else if (propId == 2413u) base = 2u;   // TMT_ROUNDINGCORNERSIZE
            else if (propId == 1205u) base = 32u;  // TMT_CAPTIONBARHEIGHT
            else if (propId == 1201u) base = 17u;  // TMT_SCROLLBARWIDTH
            uint32_t scaled = (base * dpi + 48u) / 96u;
            outVal = (scaled == 0u) ? 1u : scaled;
            return HR_OK;
        }
        // queryKind == 2u: GetThemePartSize -> packed (cx << 16) | cy
        uint32_t cx = (partId == 1u) ? 75u : 24u;
        uint32_t cy = (partId == 1u) ? 23u : 24u;
        uint32_t sx = (cx * dpi + 48u) / 96u;
        uint32_t sy = (cy * dpi + 48u) / 96u;
        outVal = ((sx & 0xFFFFu) << 16) | (sy & 0xFFFFu);
        return HR_OK;
    }

    uint32_t drawTheme(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        if (!findThemeLocked(pid, handle)) return HR_E_HANDLE;
        m_themeDrawsTotal++;
        return HR_OK;
    }

    // ========================================================================
    // 3. ShCore Per-Process DPI Awareness
    // ========================================================================

    uint32_t setProcessDpiAwareness(uint32_t pid, uint32_t awareness) noexcept {
        if (awareness > micant::abi::MICA_DPI_PER_MONITOR_AWARE) return HR_E_INVALIDARG;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_DPI_PROCS; ++i) {
            if (m_pidDpi[i].inUse && m_pidDpi[i].pid == pid) {
                return HR_E_ACCESSDENIED; // Authentic Windows NT: DPI awareness can only be set once per process!
            }
        }
        for (size_t i = 0; i < MAX_DPI_PROCS; ++i) {
            if (!m_pidDpi[i].inUse) {
                m_pidDpi[i].inUse     = true;
                m_pidDpi[i].pid       = pid;
                m_pidDpi[i].awareness = awareness;
                return HR_OK;
            }
        }
        return HR_E_OUTOFMEMORY;
    }

    uint32_t getProcessDpiAwareness(uint32_t pid) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_DPI_PROCS; ++i) {
            if (m_pidDpi[i].inUse && m_pidDpi[i].pid == pid) {
                return m_pidDpi[i].awareness;
            }
        }
        return micant::abi::MICA_DPI_UNAWARE;
    }

    // ========================================================================
    // 4. 4-Point Process Exit / Crash Auto-Reclamation
    // ========================================================================

    void cleanupProcess(uint32_t dyingPid) noexcept {
        if (dyingPid == 0u || dyingPid == 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_IORINGS; ++i) {
            if (m_rings[i].inUse && m_rings[i].ownerPid == dyingPid) {
                m_rings[i] = IoRingSlot{};
                if (m_ioRingsActive > 0u) m_ioRingsActive--;
                m_ioRingsReclaimed++;
            }
        }
        for (size_t i = 0; i < MAX_THEMES; ++i) {
            if (m_themes[i].inUse && m_themes[i].ownerPid == dyingPid) {
                m_themes[i] = ThemeSlot{};
                if (m_themesActive > 0u) m_themesActive--;
                m_themesReclaimed++;
            }
        }
        for (size_t i = 0; i < MAX_DPI_PROCS; ++i) {
            if (m_pidDpi[i].inUse && m_pidDpi[i].pid == dyingPid) {
                m_pidDpi[i] = PidDpiSlot{};
            }
        }
    }

    void fillTelemetry(
        micant::abi::MicaIoRingVmTheme83Telemetry& tel,
        uint32_t wdkListSidCalls,
        uint32_t apiSetCount
    ) noexcept {
        std::memset(&tel, 0, sizeof(tel));
        IrqTicketGuard g(m_lock);
        tel.magic                   = micant::abi::MICA_IORING_VM_THEME83_MAGIC;
        tel.ioRingsCreated          = m_ioRingsCreated;
        tel.ioRingsActive           = m_ioRingsActive;
        tel.ioRingsReclaimed        = m_ioRingsReclaimed;
        tel.ioRingSqesSubmitted     = m_ioRingSqesSubmitted;
        tel.ioRingCqesCompleted     = m_ioRingCqesCompleted;
        tel.ioRingBytesTransferred  = m_ioRingBytesTransferred;
        tel.vmPlaceholdersCreated   = __atomic_load_n(&m_vmPlaceholdersCreated, __ATOMIC_RELAXED);
        tel.vmPlaceholdersSplit     = __atomic_load_n(&m_vmPlaceholdersSplit, __ATOMIC_RELAXED);
        tel.vmPlaceholdersCoalesced = __atomic_load_n(&m_vmPlaceholdersCoalesced, __ATOMIC_RELAXED);
        tel.vmPlaceholdersReplaced  = __atomic_load_n(&m_vmPlaceholdersReplaced, __ATOMIC_RELAXED);
        tel.vmMapView3Count         = __atomic_load_n(&m_vmMapView3Count, __ATOMIC_RELAXED);
        tel.vmOfferedPages          = __atomic_load_n(&m_vmOfferedPages, __ATOMIC_RELAXED);
        tel.vmReclaimedPages        = __atomic_load_n(&m_vmReclaimedPages, __ATOMIC_RELAXED);
        tel.vmDiscardedPages        = __atomic_load_n(&m_vmDiscardedPages, __ATOMIC_RELAXED);
        tel.themesOpened            = m_themesOpened;
        tel.themesActive            = m_themesActive;
        tel.themesReclaimed         = m_themesReclaimed;
        tel.themeDrawsTotal         = m_themeDrawsTotal;
        tel.apOpsTotal              = __atomic_load_n(&m_apOpsTotal, __ATOMIC_RELAXED);
        tel.wdkListSidCalls         = wdkListSidCalls;
        tel.wdkExportCount          = 296u;
        tel.knownDllCount           = 46u;
        tel.apiSetCount             = apiSetCount;
    }

private:
    IoRingSlot* findRingLocked(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_IORING_HANDLE_TAG) return nullptr;
        for (size_t i = 0; i < MAX_IORINGS; ++i) {
            if (m_rings[i].inUse && m_rings[i].handle == handle &&
                (pid == 4u || m_rings[i].ownerPid == pid)) {
                return &m_rings[i];
            }
        }
        return nullptr;
    }

    const ThemeSlot* findThemeLocked(uint32_t pid, uint64_t handle) const noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_HTHEME_HANDLE_TAG) return nullptr;
        for (size_t i = 0; i < MAX_THEMES; ++i) {
            if (m_themes[i].inUse && m_themes[i].handle == handle &&
                (pid == 4u || m_themes[i].ownerPid == pid)) {
                return &m_themes[i];
            }
        }
        return nullptr;
    }

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool       m_initialized{false};
    IoRingSlot m_rings[MAX_IORINGS]{};
    ThemeSlot  m_themes[MAX_THEMES]{};
    PidDpiSlot m_pidDpi[MAX_DPI_PROCS]{};
    uint32_t   m_nextIoRingId{1u};
    uint32_t   m_nextThemeId{1u};

    uint32_t          m_ioRingsCreated{0u};
    uint32_t          m_ioRingsActive{0u};
    uint32_t          m_ioRingsReclaimed{0u};
    uint32_t          m_ioRingSqesSubmitted{0u};
    uint32_t          m_ioRingCqesCompleted{0u};
    uint32_t          m_ioRingBytesTransferred{0u};
    volatile uint32_t m_vmPlaceholdersCreated{0u};
    volatile uint32_t m_vmPlaceholdersSplit{0u};
    volatile uint32_t m_vmPlaceholdersCoalesced{0u};
    volatile uint32_t m_vmPlaceholdersReplaced{0u};
    volatile uint32_t m_vmMapView3Count{0u};
    volatile uint32_t m_vmOfferedPages{0u};
    volatile uint32_t m_vmReclaimedPages{0u};
    volatile uint32_t m_vmDiscardedPages{0u};
    uint32_t          m_themesOpened{0u};
    uint32_t          m_themesActive{0u};
    uint32_t          m_themesReclaimed{0u};
    uint32_t          m_themeDrawsTotal{0u};
    volatile uint32_t m_apOpsTotal{0u};
};

} // namespace micant::km::ioring_vm_theme83_baremetal
