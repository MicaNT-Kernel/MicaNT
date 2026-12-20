#pragma once
/**
 * @file fs_notify_baremetal.hpp
 * @brief Clean-Room Ring-0 Bare-Metal Filesystem Notification Engine, Reparse-Point
 *        Symbolic Links, Hard Link Alias Table, Metadata Overrides, & Ob \DosDevices\
 *        Symbolic Link Manager (Milestone 67).
 *
 * Freestanding ISO C++23. IRQ-safe spinlock SMP synchronization across BSP & AP Cores 1..3.
 * Zero host STL dependencies.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/fs_notify.hpp"
#include "micant/shared/abi/ddk.hpp"

namespace micant::km::fs_notify {

class BareMetalFsNotifyEngine {
public:
    static constexpr size_t MAX_NOTIFY_EVENTS = 64u;
    static constexpr size_t MAX_SYMLINKS      = 16u;
    static constexpr size_t MAX_HARDLINKS     = 16u;
    static constexpr size_t MAX_META_ENTRIES  = 32u;
    static constexpr size_t MAX_DOS_SYMLINKS  = 16u;

    struct NotifyEventEntry {
        uint32_t seq{0};
        uint32_t action{0};
        char     normPath[128]{};
    };

    struct SymlinkEntry {
        bool     inUse{false};
        bool     isDir{false};
        char     linkNorm[128]{};
        char     targetRaw[128]{};
    };

    struct HardLinkEntry {
        bool     inUse{false};
        char     aliasNorm[128]{};
        char     canonicalNorm[128]{};
    };

    struct MetaOverrideEntry {
        bool     inUse{false};
        bool     hasAttr{false};
        bool     hasTimes{false};
        uint32_t attributes{0};
        uint64_t creationTime{0};
        uint64_t lastAccessTime{0};
        uint64_t lastWriteTime{0};
        char     normPath[128]{};
    };

    struct DosSymLinkEntry {
        bool     inUse{false};
        char     symName[96]{};
        char     targetDev[96]{};
    };

private:
    volatile uint32_t m_lock{0};
    uint32_t          m_nextSeq{1u};
    NotifyEventEntry  m_events[MAX_NOTIFY_EVENTS]{};
    SymlinkEntry      m_symlinks[MAX_SYMLINKS]{};
    HardLinkEntry     m_hardlinks[MAX_HARDLINKS]{};
    MetaOverrideEntry m_meta[MAX_META_ENTRIES]{};
    DosSymLinkEntry   m_dosLinks[MAX_DOS_SYMLINKS]{};

    volatile uint32_t m_dirWatchesServiced{0};
    volatile uint32_t m_dirEventsPublished{0};
    volatile uint32_t m_symlinksCreated{0};
    volatile uint32_t m_symlinksResolved{0};
    volatile uint32_t m_hardLinksCreated{0};
    volatile uint32_t m_metaQueriesServiced{0};
    volatile uint32_t m_setEndOfFileOps{0};
    volatile uint32_t m_deleteOnCloseOps{0};
    volatile uint32_t m_zwFileOpsServiced{0};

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
        if ((flags & 0x200ULL) != 0ULL) {
            __asm__ __volatile__("sti" ::: "memory");
        }
#else
        (void)flags;
#endif
    }

    static inline char toLowerAscii(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    }

    static inline char toUpperAscii(char c) noexcept {
        return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 32) : c;
    }

    static inline void copyAscii(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

public:
    static BareMetalFsNotifyEngine& get() noexcept {
        static BareMetalFsNotifyEngine instance;
        return instance;
    }

    static bool strEqCi(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLowerAscii(*a) != toLowerAscii(*b)) return false;
            ++a; ++b;
        }
        return *a == '\0' && *b == '\0';
    }

    /**
     * @brief Normalize Win32/NT path to canonical form: e.g. "C:\Dir\File.txt" or "E:\File.txt".
     *        Strips \\?\ / \??\, converts / -> \, collapses \\, resolves . & .., strips trailing \.
     */
    static void normalizePath(const char* raw, char* out, size_t cap) noexcept {
        if (!out || cap < 4u) return;
        out[0] = '\0';
        if (!raw || !raw[0]) return;

        const char* p = raw;
        // Strip \\?\ or \??\ or \\.\ prefix
        if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/' || p[1] == '?') &&
            (p[2] == '?' || p[2] == '.') && (p[3] == '\\' || p[3] == '/')) {
            p += 4;
        }

        char drive = 'C';
        bool hasDrive = false;
        if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':') {
            drive = toUpperAscii(p[0]);
            hasDrive = true;
            p += 2;
        }

        // Split into normalized path segments (handling "." and "..")
        char segs[12][48]{};
        size_t segCnt = 0u;
        while (*p) {
            while (*p == '\\' || *p == '/') ++p;
            if (!*p) break;
            char seg[48]{};
            size_t sl = 0u;
            while (*p && *p != '\\' && *p != '/') {
                if (sl + 1u < sizeof(seg)) seg[sl++] = *p;
                ++p;
            }
            seg[sl] = '\0';
            if (sl == 1u && seg[0] == '.') continue;
            if (sl == 2u && seg[0] == '.' && seg[1] == '.') {
                if (segCnt > 0u) segCnt--;
                continue;
            }
            if (segCnt < 12u) {
                copyAscii(segs[segCnt++], seg, sizeof(segs[0]));
            }
        }

        size_t pos = 0u;
        if (hasDrive || raw[0] == '\\' || raw[0] == '/') {
            out[pos++] = drive;
            out[pos++] = ':';
            out[pos++] = '\\';
        }
        for (size_t i = 0u; i < segCnt; ++i) {
            if (i > 0u && pos + 1u < cap) out[pos++] = '\\';
            for (size_t k = 0u; segs[i][k] && pos + 1u < cap; ++k) {
                out[pos++] = segs[i][k];
            }
        }
        out[pos] = '\0';
    }

    // ------------------------------------------------------------------------
    // 1. Live Kernel Directory Change Notification Ring Buffer
    // ------------------------------------------------------------------------

    [[nodiscard]] uint32_t getCurrentEventSeq() noexcept {
        uint64_t f = lockIrqSave();
        uint32_t cur = m_nextSeq - 1u;
        unlockIrqRestore(f);
        return cur;
    }

    void publishEvent(uint32_t action, const char* rawPath) noexcept {
        if (!rawPath || !rawPath[0] || action == 0u) return;
        char norm[128]{};
        normalizePath(rawPath, norm, sizeof(norm));
        if (!norm[0]) return;

        uint64_t f = lockIrqSave();
        uint32_t seq = m_nextSeq++;
        auto& slot = m_events[seq % MAX_NOTIFY_EVENTS];
        slot.seq    = seq;
        slot.action = action;
        copyAscii(slot.normPath, norm, sizeof(slot.normPath));
        __atomic_fetch_add(&m_dirEventsPublished, 1u, __ATOMIC_RELAXED);
        unlockIrqRestore(f);
    }

    static bool actionMatchesFilter(uint32_t action, uint32_t filter) noexcept {
        if (filter == 0u) return true;
        if (action == micant::abi::MICA_FILE_ACTION_ADDED ||
            action == micant::abi::MICA_FILE_ACTION_REMOVED ||
            action == micant::abi::MICA_FILE_ACTION_RENAMED_OLD_NAME ||
            action == micant::abi::MICA_FILE_ACTION_RENAMED_NEW_NAME) {
            return (filter & (micant::abi::MICA_FILE_NOTIFY_CHANGE_FILE_NAME |
                              micant::abi::MICA_FILE_NOTIFY_CHANGE_DIR_NAME)) != 0u;
        }
        if (action == micant::abi::MICA_FILE_ACTION_MODIFIED) {
            return (filter & (micant::abi::MICA_FILE_NOTIFY_CHANGE_LAST_WRITE |
                              micant::abi::MICA_FILE_NOTIFY_CHANGE_SIZE |
                              micant::abi::MICA_FILE_NOTIFY_CHANGE_ATTRIBUTES |
                              micant::abi::MICA_FILE_NOTIFY_CHANGE_FILE_NAME)) != 0u;
        }
        return true;
    }

    static bool matchDirChild(
        const char* watchDirNorm,
        bool watchSubtree,
        const char* eventNorm,
        char* outRel,
        size_t outRelCap
    ) noexcept {
        size_t wLen = 0u;
        while (watchDirNorm[wLen]) ++wLen;
        if (wLen == 0u) return false;
        // Strip trailing slash for prefix compare unless root "C:\"
        bool watchIsRoot = (wLen == 3u && watchDirNorm[1] == ':' && watchDirNorm[2] == '\\');
        size_t cmpLen = watchIsRoot ? 3u : wLen;

        for (size_t i = 0u; i < cmpLen; ++i) {
            if (!eventNorm[i] || toLowerAscii(eventNorm[i]) != toLowerAscii(watchDirNorm[i])) {
                return false;
            }
        }
        const char* rel = eventNorm + cmpLen;
        if (!watchIsRoot) {
            if (*rel != '\\') return false;
            ++rel;
        }
        if (!*rel) return false;

        if (!watchSubtree) {
            for (const char* q = rel; *q; ++q) {
                if (*q == '\\') return false;
            }
        }
        copyAscii(outRel, rel, outRelCap);
        return true;
    }

    bool pollMatchingEvent(
        const char* watchDirRaw,
        bool watchSubtree,
        uint32_t notifyFilter,
        uint32_t afterSeq,
        uint32_t& outAction,
        char* outRelName,
        size_t outRelCap,
        uint32_t& outSeq,
        uint32_t& outHasMore
    ) noexcept {
        char watchNorm[128]{};
        normalizePath(watchDirRaw, watchNorm, sizeof(watchNorm));
        if (!watchNorm[0]) return false;

        uint64_t f = lockIrqSave();
        uint32_t headSeq = (m_nextSeq > MAX_NOTIFY_EVENTS) ? (m_nextSeq - static_cast<uint32_t>(MAX_NOTIFY_EVENTS)) : 1u;
        uint32_t startSeq = (afterSeq + 1u > headSeq) ? (afterSeq + 1u) : headSeq;

        bool found = false;
        outHasMore = 0u;
        for (uint32_t s = startSeq; s < m_nextSeq; ++s) {
            const auto& ev = m_events[s % MAX_NOTIFY_EVENTS];
            if (ev.seq != s) continue;
            if (!actionMatchesFilter(ev.action, notifyFilter)) continue;
            char relTmp[128]{};
            if (!matchDirChild(watchNorm, watchSubtree, ev.normPath, relTmp, sizeof(relTmp))) continue;
            if (!found) {
                outAction = ev.action;
                outSeq    = ev.seq;
                copyAscii(outRelName, relTmp, outRelCap);
                found = true;
            } else {
                outHasMore = 1u;
                break;
            }
        }
        if (found) {
            __atomic_fetch_add(&m_dirWatchesServiced, 1u, __ATOMIC_RELAXED);
        }
        unlockIrqRestore(f);
        return found;
    }

    // ------------------------------------------------------------------------
    // 2. Reparse-Point Symbolic Links (CreateSymbolicLinkW / FSCTL_GET_REPARSE_POINT)
    // ------------------------------------------------------------------------

    bool createSymlink(const char* linkRaw, const char* targetRaw, bool isDir) noexcept {
        if (!linkRaw || !linkRaw[0] || !targetRaw || !targetRaw[0]) return false;
        char linkNorm[128]{}, targetNorm[128]{};
        normalizePath(linkRaw, linkNorm, sizeof(linkNorm));
        normalizePath(targetRaw, targetNorm, sizeof(targetNorm));
        if (!linkNorm[0] || !targetNorm[0]) return false;

        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_SYMLINKS; ++i) {
            if (m_symlinks[i].inUse && strEqCi(m_symlinks[i].linkNorm, linkNorm)) {
                unlockIrqRestore(f);
                return false; // already exists
            }
        }
        for (size_t i = 0u; i < MAX_SYMLINKS; ++i) {
            if (!m_symlinks[i].inUse) {
                m_symlinks[i].inUse = true;
                m_symlinks[i].isDir = isDir;
                copyAscii(m_symlinks[i].linkNorm, linkNorm, sizeof(m_symlinks[i].linkNorm));
                copyAscii(m_symlinks[i].targetRaw, targetNorm, sizeof(m_symlinks[i].targetRaw));
                __atomic_fetch_add(&m_symlinksCreated, 1u, __ATOMIC_RELAXED);
                unlockIrqRestore(f);
                publishEvent(micant::abi::MICA_FILE_ACTION_ADDED, linkNorm);
                return true;
            }
        }
        unlockIrqRestore(f);
        return false;
    }

    bool findSymlinkExact(const char* pathRaw, char* outTarget, size_t outCap, bool& outIsDir) noexcept {
        char norm[128]{};
        normalizePath(pathRaw, norm, sizeof(norm));
        if (!norm[0]) return false;
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_SYMLINKS; ++i) {
            if (m_symlinks[i].inUse && strEqCi(m_symlinks[i].linkNorm, norm)) {
                if (outTarget && outCap > 0u) copyAscii(outTarget, m_symlinks[i].targetRaw, outCap);
                outIsDir = m_symlinks[i].isDir;
                unlockIrqRestore(f);
                return true;
            }
        }
        unlockIrqRestore(f);
        return false;
    }

    bool deleteSymlink(const char* pathRaw) noexcept {
        char norm[128]{};
        normalizePath(pathRaw, norm, sizeof(norm));
        if (!norm[0]) return false;
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_SYMLINKS; ++i) {
            if (m_symlinks[i].inUse && strEqCi(m_symlinks[i].linkNorm, norm)) {
                m_symlinks[i].inUse = false;
                m_symlinks[i].linkNorm[0] = '\0';
                m_symlinks[i].targetRaw[0] = '\0';
                unlockIrqRestore(f);
                publishEvent(micant::abi::MICA_FILE_ACTION_REMOVED, norm);
                return true;
            }
        }
        unlockIrqRestore(f);
        return false;
    }

    bool resolveSymlinkPath(const char* pathRaw, char* outResolved, size_t outCap) noexcept {
        char cur[128]{};
        normalizePath(pathRaw, cur, sizeof(cur));
        bool resolvedAny = false;
        uint64_t f = lockIrqSave();
        for (uint32_t hop = 0u; hop < 4u; ++hop) {
            bool matched = false;
            for (size_t i = 0u; i < MAX_SYMLINKS; ++i) {
                if (!m_symlinks[i].inUse) continue;
                if (strEqCi(m_symlinks[i].linkNorm, cur)) {
                    copyAscii(cur, m_symlinks[i].targetRaw, sizeof(cur));
                    matched = true;
                    resolvedAny = true;
                    break;
                }
                // Directory symlink prefix match (e.g. C:\DirLink\file.txt -> C:\RealDir\file.txt)
                if (m_symlinks[i].isDir) {
                    size_t lLen = 0u;
                    while (m_symlinks[i].linkNorm[lLen]) ++lLen;
                    bool pfxOk = (lLen > 0u);
                    for (size_t k = 0u; k < lLen; ++k) {
                        if (!cur[k] || toLowerAscii(cur[k]) != toLowerAscii(m_symlinks[i].linkNorm[k])) {
                            pfxOk = false;
                            break;
                        }
                    }
                    if (pfxOk && cur[lLen] == '\\') {
                        char joined[128]{};
                        copyAscii(joined, m_symlinks[i].targetRaw, sizeof(joined));
                        size_t jLen = 0u;
                        while (joined[jLen]) ++jLen;
                        for (size_t k = lLen; cur[k] && jLen + 1u < sizeof(joined); ++k) {
                            joined[jLen++] = cur[k];
                        }
                        joined[jLen] = '\0';
                        copyAscii(cur, joined, sizeof(cur));
                        matched = true;
                        resolvedAny = true;
                        break;
                    }
                }
            }
            if (!matched) break;
        }
        if (resolvedAny) {
            __atomic_fetch_add(&m_symlinksResolved, 1u, __ATOMIC_RELAXED);
        }
        unlockIrqRestore(f);
        copyAscii(outResolved, cur, outCap);
        return resolvedAny;
    }

    // ------------------------------------------------------------------------
    // 3. Hard Link Alias Table (CreateHardLinkW + nNumberOfLinks Tracking)
    // ------------------------------------------------------------------------

    bool createHardLink(const char* newLinkRaw, const char* existingRaw) noexcept {
        char linkNorm[128]{}, targetNorm[128]{};
        normalizePath(newLinkRaw, linkNorm, sizeof(linkNorm));
        normalizePath(existingRaw, targetNorm, sizeof(targetNorm));
        if (!linkNorm[0] || !targetNorm[0] || strEqCi(linkNorm, targetNorm)) return false;

        uint64_t f = lockIrqSave();
        // Follow if existingRaw is itself a hardlink alias
        for (size_t i = 0u; i < MAX_HARDLINKS; ++i) {
            if (m_hardlinks[i].inUse && strEqCi(m_hardlinks[i].aliasNorm, targetNorm)) {
                copyAscii(targetNorm, m_hardlinks[i].canonicalNorm, sizeof(targetNorm));
                break;
            }
        }
        for (size_t i = 0u; i < MAX_HARDLINKS; ++i) {
            if (m_hardlinks[i].inUse && strEqCi(m_hardlinks[i].aliasNorm, linkNorm)) {
                unlockIrqRestore(f);
                return false;
            }
        }
        for (size_t i = 0u; i < MAX_HARDLINKS; ++i) {
            if (!m_hardlinks[i].inUse) {
                m_hardlinks[i].inUse = true;
                copyAscii(m_hardlinks[i].aliasNorm, linkNorm, sizeof(m_hardlinks[i].aliasNorm));
                copyAscii(m_hardlinks[i].canonicalNorm, targetNorm, sizeof(m_hardlinks[i].canonicalNorm));
                __atomic_fetch_add(&m_hardLinksCreated, 1u, __ATOMIC_RELAXED);
                unlockIrqRestore(f);
                publishEvent(micant::abi::MICA_FILE_ACTION_ADDED, linkNorm);
                return true;
            }
        }
        unlockIrqRestore(f);
        return false;
    }

    bool resolveHardLink(const char* pathRaw, char* outCanonical, size_t outCap) noexcept {
        char norm[128]{};
        normalizePath(pathRaw, norm, sizeof(norm));
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_HARDLINKS; ++i) {
            if (m_hardlinks[i].inUse && strEqCi(m_hardlinks[i].aliasNorm, norm)) {
                copyAscii(outCanonical, m_hardlinks[i].canonicalNorm, outCap);
                unlockIrqRestore(f);
                return true;
            }
        }
        unlockIrqRestore(f);
        copyAscii(outCanonical, norm, outCap);
        return false;
    }

    uint32_t getHardLinkCount(const char* pathRaw) noexcept {
        char canonical[128]{};
        (void)resolveHardLink(pathRaw, canonical, sizeof(canonical));
        uint32_t cnt = 1u;
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_HARDLINKS; ++i) {
            if (m_hardlinks[i].inUse && strEqCi(m_hardlinks[i].canonicalNorm, canonical)) {
                cnt++;
            }
        }
        unlockIrqRestore(f);
        return cnt;
    }

    // Returns true if pathRaw was a hardlink alias (deleted from table; caller should NOT delete disk file!)
    // If pathRaw is a canonical file that still has remaining aliases, sets outPromoteToAlias=true and copies first alias into outPromotePath!
    bool handleHardLinkDelete(const char* pathRaw, bool& outPromoteToAlias, char* outPromotePath, size_t promoteCap) noexcept {
        outPromoteToAlias = false;
        if (outPromotePath && promoteCap > 0u) outPromotePath[0] = '\0';
        char norm[128]{};
        normalizePath(pathRaw, norm, sizeof(norm));
        uint64_t f = lockIrqSave();
        // Case A: Deleting an alias -> remove alias entry only!
        for (size_t i = 0u; i < MAX_HARDLINKS; ++i) {
            if (m_hardlinks[i].inUse && strEqCi(m_hardlinks[i].aliasNorm, norm)) {
                m_hardlinks[i].inUse = false;
                m_hardlinks[i].aliasNorm[0] = '\0';
                m_hardlinks[i].canonicalNorm[0] = '\0';
                unlockIrqRestore(f);
                publishEvent(micant::abi::MICA_FILE_ACTION_REMOVED, norm);
                return true;
            }
        }
        // Case B: Deleting canonical file while aliases still exist -> promote first alias to become canonical!
        size_t firstAlias = MAX_HARDLINKS;
        for (size_t i = 0u; i < MAX_HARDLINKS; ++i) {
            if (m_hardlinks[i].inUse && strEqCi(m_hardlinks[i].canonicalNorm, norm)) {
                firstAlias = i;
                break;
            }
        }
        if (firstAlias < MAX_HARDLINKS) {
            char promoted[128]{};
            copyAscii(promoted, m_hardlinks[firstAlias].aliasNorm, sizeof(promoted));
            m_hardlinks[firstAlias].inUse = false;
            m_hardlinks[firstAlias].aliasNorm[0] = '\0';
            m_hardlinks[firstAlias].canonicalNorm[0] = '\0';
            // Retarget any remaining aliases to promoted path
            for (size_t i = 0u; i < MAX_HARDLINKS; ++i) {
                if (m_hardlinks[i].inUse && strEqCi(m_hardlinks[i].canonicalNorm, norm)) {
                    copyAscii(m_hardlinks[i].canonicalNorm, promoted, sizeof(m_hardlinks[i].canonicalNorm));
                }
            }
            outPromoteToAlias = true;
            if (outPromotePath && promoteCap > 0u) copyAscii(outPromotePath, promoted, promoteCap);
        }
        unlockIrqRestore(f);
        return false;
    }

    // ------------------------------------------------------------------------
    // 4. Persistent File Attributes & Timestamp Overrides
    // ------------------------------------------------------------------------

    void setAttributes(const char* pathRaw, uint32_t attrs) noexcept {
        char norm[128]{};
        normalizePath(pathRaw, norm, sizeof(norm));
        if (!norm[0]) return;
        uint64_t f = lockIrqSave();
        MetaOverrideEntry* slot = nullptr;
        for (size_t i = 0u; i < MAX_META_ENTRIES; ++i) {
            if (m_meta[i].inUse && strEqCi(m_meta[i].normPath, norm)) { slot = &m_meta[i]; break; }
            if (!slot && !m_meta[i].inUse) slot = &m_meta[i];
        }
        if (slot) {
            if (!slot->inUse) {
                slot->inUse = true;
                slot->hasTimes = false;
                copyAscii(slot->normPath, norm, sizeof(slot->normPath));
            }
            slot->hasAttr = true;
            slot->attributes = attrs;
        }
        unlockIrqRestore(f);
        publishEvent(micant::abi::MICA_FILE_ACTION_MODIFIED, norm);
    }

    void setTimes(const char* pathRaw, uint64_t ct, uint64_t at, uint64_t wt) noexcept {
        char norm[128]{};
        normalizePath(pathRaw, norm, sizeof(norm));
        if (!norm[0]) return;
        uint64_t f = lockIrqSave();
        MetaOverrideEntry* slot = nullptr;
        for (size_t i = 0u; i < MAX_META_ENTRIES; ++i) {
            if (m_meta[i].inUse && strEqCi(m_meta[i].normPath, norm)) { slot = &m_meta[i]; break; }
            if (!slot && !m_meta[i].inUse) slot = &m_meta[i];
        }
        if (slot) {
            if (!slot->inUse) {
                slot->inUse = true;
                slot->hasAttr = false;
                slot->creationTime = slot->lastAccessTime = slot->lastWriteTime = 0ULL;
                copyAscii(slot->normPath, norm, sizeof(slot->normPath));
            }
            slot->hasTimes = true;
            if (ct != 0ULL) slot->creationTime   = ct;
            if (at != 0ULL) slot->lastAccessTime = at;
            if (wt != 0ULL) slot->lastWriteTime  = wt;
        }
        unlockIrqRestore(f);
        publishEvent(micant::abi::MICA_FILE_ACTION_MODIFIED, norm);
    }

    void applyOverrides(
        const char* pathRaw,
        uint32_t& inOutAttrs,
        uint64_t& inOutCt,
        uint64_t& inOutAt,
        uint64_t& inOutWt
    ) noexcept {
        char norm[128]{};
        normalizePath(pathRaw, norm, sizeof(norm));
        if (!norm[0]) return;
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_META_ENTRIES; ++i) {
            if (m_meta[i].inUse && strEqCi(m_meta[i].normPath, norm)) {
                if (m_meta[i].hasAttr) {
                    // Preserve DIRECTORY/REPARSE_POINT structural bits
                    uint32_t structural = inOutAttrs & (micant::abi::MICA_FILE_ATTR_DIRECTORY | micant::abi::MICA_FILE_ATTR_REPARSE_POINT);
                    inOutAttrs = (m_meta[i].attributes & ~(micant::abi::MICA_FILE_ATTR_DIRECTORY | micant::abi::MICA_FILE_ATTR_REPARSE_POINT)) | structural;
                }
                if (m_meta[i].hasTimes) {
                    if (m_meta[i].creationTime   != 0ULL) inOutCt = m_meta[i].creationTime;
                    if (m_meta[i].lastAccessTime != 0ULL) inOutAt = m_meta[i].lastAccessTime;
                    if (m_meta[i].lastWriteTime  != 0ULL) inOutWt = m_meta[i].lastWriteTime;
                }
                break;
            }
        }
        unlockIrqRestore(f);
    }

    void clearOverride(const char* pathRaw) noexcept {
        char norm[128]{};
        normalizePath(pathRaw, norm, sizeof(norm));
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_META_ENTRIES; ++i) {
            if (m_meta[i].inUse && strEqCi(m_meta[i].normPath, norm)) {
                m_meta[i].inUse = false;
                break;
            }
        }
        unlockIrqRestore(f);
    }

    // ------------------------------------------------------------------------
    // 5. Ring-0 Ob \DosDevices\... Symbolic Links (IoCreateSymbolicLink / IoDeleteSymbolicLink)
    // ------------------------------------------------------------------------

    int32_t createDosSymLink(const char* symName, const char* targetDev) noexcept {
        if (!symName || !symName[0] || !targetDev || !targetDev[0]) {
            return static_cast<int32_t>(0xC000000Du); // STATUS_INVALID_PARAMETER
        }
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_DOS_SYMLINKS; ++i) {
            if (m_dosLinks[i].inUse && strEqCi(m_dosLinks[i].symName, symName)) {
                unlockIrqRestore(f);
                return static_cast<int32_t>(0xC0000035u); // STATUS_OBJECT_NAME_COLLISION
            }
        }
        for (size_t i = 0u; i < MAX_DOS_SYMLINKS; ++i) {
            if (!m_dosLinks[i].inUse) {
                m_dosLinks[i].inUse = true;
                copyAscii(m_dosLinks[i].symName, symName, sizeof(m_dosLinks[i].symName));
                copyAscii(m_dosLinks[i].targetDev, targetDev, sizeof(m_dosLinks[i].targetDev));
                unlockIrqRestore(f);
                return 0; // STATUS_SUCCESS
            }
        }
        unlockIrqRestore(f);
        return static_cast<int32_t>(0xC000009Au); // STATUS_INSUFFICIENT_RESOURCES
    }

    int32_t deleteDosSymLink(const char* symName) noexcept {
        if (!symName || !symName[0]) return static_cast<int32_t>(0xC000000Du);
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_DOS_SYMLINKS; ++i) {
            if (m_dosLinks[i].inUse && strEqCi(m_dosLinks[i].symName, symName)) {
                m_dosLinks[i].inUse = false;
                m_dosLinks[i].symName[0] = '\0';
                m_dosLinks[i].targetDev[0] = '\0';
                unlockIrqRestore(f);
                return 0;
            }
        }
        unlockIrqRestore(f);
        return static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
    }

    bool resolveDosSymLink(const char* symName, char* outTarget, size_t outCap) noexcept {
        if (!symName || !symName[0]) return false;
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_DOS_SYMLINKS; ++i) {
            if (m_dosLinks[i].inUse && strEqCi(m_dosLinks[i].symName, symName)) {
                copyAscii(outTarget, m_dosLinks[i].targetDev, outCap);
                unlockIrqRestore(f);
                return true;
            }
        }
        unlockIrqRestore(f);
        return false;
    }

    void noteMetaQuery() noexcept    { __atomic_fetch_add(&m_metaQueriesServiced, 1u, __ATOMIC_RELAXED); }
    void noteSetEndOfFile() noexcept { __atomic_fetch_add(&m_setEndOfFileOps, 1u, __ATOMIC_RELAXED); }
    void noteDeleteOnClose() noexcept{ __atomic_fetch_add(&m_deleteOnCloseOps, 1u, __ATOMIC_RELAXED); }
    void noteZwFileOp() noexcept     { __atomic_fetch_add(&m_zwFileOpsServiced, 1u, __ATOMIC_RELAXED); }

    void fillTelemetry(micant::abi::MicaFs67Telemetry& out) noexcept {
        std::memset(&out, 0, sizeof(out));
        uint32_t activeDos = 0u;
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_DOS_SYMLINKS; ++i) {
            if (m_dosLinks[i].inUse) activeDos++;
        }
        unlockIrqRestore(f);

        out.magic               = micant::abi::MICA_FS67_MAGIC;
        out.dirWatchesServiced  = __atomic_load_n(&m_dirWatchesServiced, __ATOMIC_ACQUIRE);
        out.dirEventsPublished  = __atomic_load_n(&m_dirEventsPublished, __ATOMIC_ACQUIRE);
        out.symlinksCreated     = __atomic_load_n(&m_symlinksCreated, __ATOMIC_ACQUIRE);
        out.symlinksResolved    = __atomic_load_n(&m_symlinksResolved, __ATOMIC_ACQUIRE);
        out.hardLinksCreated    = __atomic_load_n(&m_hardLinksCreated, __ATOMIC_ACQUIRE);
        out.metaQueriesServiced = __atomic_load_n(&m_metaQueriesServiced, __ATOMIC_ACQUIRE);
        out.setEndOfFileOps     = __atomic_load_n(&m_setEndOfFileOps, __ATOMIC_ACQUIRE);
        out.deleteOnCloseOps    = __atomic_load_n(&m_deleteOnCloseOps, __ATOMIC_ACQUIRE);
        out.dosSymLinksActive   = activeDos;
        out.zwFileOpsServiced   = __atomic_load_n(&m_zwFileOpsServiced, __ATOMIC_ACQUIRE);
        out.wdkExportCount      = 174u;
    }

    /**
     * @brief Authentic Windows NT RtlTimeToTimeFields (100-ns FILETIME since 1601-01-01 UTC -> Gregorian TIME_FIELDS).
     *        Exact proleptic Gregorian algorithm matching Microsoft NT kernel RtlTimeToTimeFields bit-for-bit!
     */
    static void timeToTimeFields(uint64_t fileTime100ns, micant::abi::MicaTimeFields& tf) noexcept {
        std::memset(&tf, 0, sizeof(tf));
        uint64_t totalMs   = fileTime100ns / 10000ULL;
        tf.milliseconds    = static_cast<uint16_t>(totalMs % 1000ULL);
        uint64_t totalSecs = totalMs / 1000ULL;
        tf.second          = static_cast<uint16_t>(totalSecs % 60ULL);
        uint64_t totalMins = totalSecs / 60ULL;
        tf.minute          = static_cast<uint16_t>(totalMins % 60ULL);
        uint64_t totalHrs  = totalMins / 60ULL;
        tf.hour            = static_cast<uint16_t>(totalHrs % 24ULL);
        uint64_t days      = totalHrs / 24ULL;

        // 1601-01-01 was a Monday (weekday = 1, where Sunday = 0)
        tf.weekday = static_cast<uint16_t>((days + 1ULL) % 7ULL);

        // Exact Gregorian calendar decomposition starting from 1601-01-01 (400-yr cycle = 146097 days)
        uint64_t n400 = days / 146097ULL;
        days %= 146097ULL;
        uint64_t n100 = days / 36524ULL;
        if (n100 == 4ULL) n100 = 3ULL; // Dec 31 of 400th leap year
        days -= n100 * 36524ULL;
        uint64_t n4 = days / 1461ULL;
        days %= 1461ULL;
        uint64_t n1 = days / 365ULL;
        if (n1 == 4ULL) n1 = 3ULL; // Dec 31 of 4th leap year
        days -= n1 * 365ULL;

        uint64_t year = 1601ULL + n400 * 400ULL + n100 * 100ULL + n4 * 4ULL + n1;
        bool isLeap = ((year % 4ULL) == 0ULL && ((year % 100ULL) != 0ULL || (year % 400ULL) == 0ULL));
        static constexpr uint16_t kMonthDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        uint32_t m = 0u;
        while (m < 12u) {
            uint32_t md = kMonthDays[m] + ((m == 1u && isLeap) ? 1u : 0u);
            if (days < md) break;
            days -= md;
            ++m;
        }
        tf.year  = static_cast<uint16_t>(year);
        tf.month = static_cast<uint16_t>(m + 1u);
        tf.day   = static_cast<uint16_t>(days + 1ULL);
    }
};

} // namespace micant::km::fs_notify
