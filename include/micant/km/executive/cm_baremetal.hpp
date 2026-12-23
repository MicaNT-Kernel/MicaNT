// ============================================================================
// MicaNT: Sovereign Freestanding Ring-0 NT Configuration Manager & Binary
//         Registry Hive Engine (cm_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Configuration Manager compiled
//   directly into ntoskrnl.exe.
//
//   Implements authentic Windows NT binary Registry Hive (`regf` v1.3 / `hbin` /
//   `nk` / `lf` / `lh` / `li` / `vk`) loading, querying, creation, mutation,
//   deletion, enumeration, binary serialization (with sequence bump & XOR-32
//   header checksum at 0x1FC), and live write-back persistence directly onto
//   ALL 5 canonical NT System32\config\ hives over NTFS 3.1 NVMe/AHCI DMA:
//     0 = SYSTEM   (HKLM\SYSTEM)
//     1 = SOFTWARE (HKLM\SOFTWARE)
//     2 = SAM      (HKLM\SAM)
//     3 = SECURITY (HKLM\SECURITY)
//     4 = DEFAULT  (HKU\.DEFAULT / HKCU)
//
//   Milestone 54 Full NT Cm Parity:
//     - SMP IRQ-safe spinlock + MAX_KEY_DEPTH=16 recursion guard
//     - Volatile keys (REG_OPTION_VOLATILE, RAM-only, excluded from regf flush)
//     - Registry Symbolic Links (REG_OPTION_CREATE_LINK / REG_LINK + 8-hop cycle guard)
//     - Authentic NtDeleteKey (leaf-only) & NtQueryKey metadata
//     - Per-key Security Descriptors (SeAccessCheck DACL + MIC enforcement)
//     - RegNotifyChangeKeyValue (NtNotifyChangeKey event signaling + subtree watch)
//     - Altitude-sorted Ring-0 WDK CmRegisterCallbackEx / CmUnRegisterCallback
//
// Clean-Room ISO C++23. Zero mocks, zero third-party dependencies.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"
#include "micant/shared/abi/cm_ldr.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/security.hpp"

namespace micant::km::cm_baremetal {

inline constexpr uint64_t HKEY_CLASSES_ROOT_VAL   = 0x80000000ULL;
inline constexpr uint64_t HKEY_CURRENT_USER_VAL   = 0x80000001ULL;
inline constexpr uint64_t HKEY_LOCAL_MACHINE_VAL  = 0x80000002ULL;
inline constexpr uint64_t HKEY_USERS_VAL          = 0x80000003ULL;

inline constexpr uint64_t REG_KEY_HANDLE_TAG      = 0x50000000ULL;

inline constexpr uint32_t CM_REG_NONE             = 0;
inline constexpr uint32_t CM_REG_SZ               = 1;
inline constexpr uint32_t CM_REG_EXPAND_SZ        = 2;
inline constexpr uint32_t CM_REG_BINARY           = 3;
inline constexpr uint32_t CM_REG_DWORD            = 4;
inline constexpr uint32_t CM_REG_LINK             = 6;
inline constexpr uint32_t CM_REG_QWORD            = 11;

inline constexpr uint32_t CM_REG_CREATED_NEW_KEY     = 1;
inline constexpr uint32_t CM_REG_OPENED_EXISTING_KEY = 2;

inline constexpr size_t MAX_HIVES          = 5;  // 0=SYSTEM, 1=SOFTWARE, 2=SAM, 3=SECURITY, 4=DEFAULT
inline constexpr size_t MAX_KEYS_PER_HIVE  = 48;
inline constexpr size_t MAX_VALS_PER_KEY   = 16;
inline constexpr size_t MAX_KEY_HANDLES    = 64;
inline constexpr size_t MAX_HIVE_BYTES     = 32768; // 32 KB max binary hive image
inline constexpr uint32_t MAX_KEY_DEPTH    = 16;
inline constexpr uint32_t MAX_SYMLINK_HOPS = 8;
inline constexpr size_t MAX_KEY_SDS        = 16;
inline constexpr size_t MAX_NOTIFY_WATCHES = 16;
inline constexpr size_t MAX_CM_CALLBACKS   = 16;

struct CmIrqSpinLock {
    mutable volatile uint32_t flag{0};

    uint64_t lockIrqSave() const noexcept {
        uint64_t rflags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
        while (__atomic_exchange_n(&flag, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return rflags;
    }

    void unlockIrqRestore(uint64_t rflags) const noexcept {
        __atomic_store_n(&flag, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (rflags & (1ULL << 9)) {
            __asm__ __volatile__("sti" ::: "memory");
        }
#else
        (void)rflags;
#endif
    }
};

struct CmValue {
    bool     inUse;
    char     name[48];
    uint32_t type;
    uint32_t dataSize;
    uint8_t  data[160];
};

struct CmKeyNode {
    bool     inUse;
    bool     isVolatile;
    bool     isSymlink;
    int8_t   sdSlot; // -1 = default/inherited, 0..MAX_KEY_SDS-1 = custom MicaSecurityDescriptor
    char     name[48];
    int32_t  parentIdx;
    uint32_t valueCount;
    CmValue  values[MAX_VALS_PER_KEY];
};

struct CmHive {
    bool      loaded;
    char      hiveName[16];       // "SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"
    char      ntfsPath[64];       // "\\Windows\\System32\\config\\SYSTEM"
    uint32_t  sequence;
    uint32_t  headerChecksum;
    uint32_t  rawSizeBytes;
    uint32_t  flushCount;
    uint32_t  keyCount;
    uint32_t  totalValuesLoaded;
    CmKeyNode keys[MAX_KEYS_PER_HIVE];
};

struct CmKeyHandle {
    bool     inUse;
    uint8_t  hiveIdx;
    int32_t  keyIdx;
    uint32_t ownerPid;
    uint32_t grantedAccess;
};

struct CmKeySdSlot {
    bool                                inUse{false};
    uint8_t                             hiveIdx{0};
    int32_t                             keyIdx{-1};
    micant::abi::MicaSecurityDescriptor sd{};
};

struct CmNotifyWatcher {
    bool     inUse{false};
    uint8_t  hiveIdx{0};
    bool     watchSubtree{false};
    int32_t  keyIdx{-1};
    uint32_t ownerPid{0};
    uint32_t notifyFilter{0};
    uint64_t eventHandle{0};
};

struct CmCallbackSlot {
    bool                                  inUse{false};
    uint32_t                              altitude{0};
    uint64_t                              cookie{0};
    void*                                 context{nullptr};
    micant::abi::MicaCmRegistryCallbackFn fn{nullptr};
};

// Scratch 32 KB hive read/write buffer in kernel BSS
alignas(4096) inline uint8_t s_hiveIoBuf[MAX_HIVE_BYTES];

class BareMetalConfigManager {
public:
    using SeAccessCheckSinkFn = uint32_t (*)(uint32_t callerPid, const micant::abi::MicaSecurityDescriptor& sd, uint32_t desiredAccess) noexcept;
    using NotifyEventSignalSinkFn = void (*)(uint32_t ownerPid, uint64_t eventHandle) noexcept;
    using SmapLockSinkFn = uint64_t (*)(bool lockForRing0Callback, uint64_t savedToken) noexcept;

private:
    CmHive          m_hives[MAX_HIVES]{};
    CmKeyHandle     m_handles[MAX_KEY_HANDLES]{};
    CmKeySdSlot     m_sdSlots[MAX_KEY_SDS]{};
    CmNotifyWatcher m_watchers[MAX_NOTIFY_WATCHES]{};
    CmCallbackSlot  m_callbacks[MAX_CM_CALLBACKS]{};
    uint32_t        m_callbackCount{0};
    uint64_t        m_nextCookie{0x434D434200000001ULL};
    uint32_t        m_notificationsDelivered{0};
    uint32_t        m_callbackInvocations{0};
    uint32_t        m_callbackBlocks{0};
    uint32_t        m_keysDeletedTotal{0};
    bool            m_initialized{false};
    CmIrqSpinLock   m_lock{};

    SeAccessCheckSinkFn     m_seCheckSink{nullptr};
    NotifyEventSignalSinkFn m_notifySignalSink{nullptr};
    SmapLockSinkFn          m_smapLockSink{nullptr};

    static inline char toLower(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    }

    static bool strCaseEq(const char* a, const char* b) noexcept {
        size_t i = 0;
        while (a[i] && b[i]) {
            if (toLower(a[i]) != toLower(b[i])) return false;
            ++i;
        }
        return a[i] == '\0' && b[i] == '\0';
    }

    static void copyTrunc(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static void appendTrunc(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || !src || cap == 0) return;
        size_t len = 0;
        while (len < cap && dst[len]) ++len;
        size_t i = 0;
        while (src[i] && len + 1 < cap) dst[len++] = src[i++];
        if (len < cap) dst[len] = '\0';
    }

    static uint16_t rd16(const uint8_t* p) noexcept { uint16_t v = 0; std::memcpy(&v, p, 2); return v; }
    static uint32_t rd32(const uint8_t* p) noexcept { uint32_t v = 0; std::memcpy(&v, p, 4); return v; }
    static int32_t  rdi32(const uint8_t* p) noexcept { int32_t v = 0; std::memcpy(&v, p, 4); return v; }
    static void     wr16(uint8_t* p, uint16_t v) noexcept { std::memcpy(p, &v, 2); }
    static void     wr32(uint8_t* p, uint32_t v) noexcept { std::memcpy(p, &v, 4); }
    static void     wri32(uint8_t* p, int32_t v) noexcept { std::memcpy(p, &v, 4); }
    static void     wr64(uint8_t* p, uint64_t v) noexcept { std::memcpy(p, &v, 8); }

    static uint32_t computeRegfChecksum(const uint8_t* base4k) noexcept {
        uint32_t crc = 0;
        for (size_t off = 0; off < 0x1FC; off += 4) crc ^= rd32(base4k + off);
        if (crc == 0) crc = 1;
        else if (crc == 0xFFFFFFFFu) crc = 0xFFFFFFFEu;
        return crc;
    }

    int32_t findChildKeyLocked(const CmHive& hive, int32_t parentIdx, const char* name) const noexcept {
        for (uint32_t i = 0; i < hive.keyCount; ++i) {
            if (hive.keys[i].inUse && hive.keys[i].parentIdx == parentIdx &&
                strCaseEq(hive.keys[i].name, name)) {
                return static_cast<int32_t>(i);
            }
        }
        return -1;
    }

    int32_t allocKeyNodeLocked(CmHive& hive, int32_t parentIdx, const char* name) noexcept {
        // Reuse any deleted slot first before bumping keyCount!
        int32_t idx = -1;
        for (uint32_t i = 0; i < hive.keyCount; ++i) {
            if (!hive.keys[i].inUse) {
                idx = static_cast<int32_t>(i);
                break;
            }
        }
        if (idx < 0) {
            if (hive.keyCount >= MAX_KEYS_PER_HIVE) return -1;
            idx = static_cast<int32_t>(hive.keyCount++);
        }
        auto& k = hive.keys[idx];
        std::memset(&k, 0, sizeof(k));
        k.inUse     = true;
        k.sdSlot    = -1;
        k.parentIdx = parentIdx;
        copyTrunc(k.name, sizeof(k.name), name);
        return idx;
    }

    void buildKeyFullPathLocked(uint8_t hiveIdx, int32_t keyIdx, char* outBuf, size_t cap) const noexcept {
        if (!outBuf || cap == 0) return;
        outBuf[0] = '\0';
        if (hiveIdx >= MAX_HIVES || keyIdx < 0 || static_cast<uint32_t>(keyIdx) >= m_hives[hiveIdx].keyCount) return;
        const auto& h = m_hives[hiveIdx];
        const char* chain[MAX_KEY_DEPTH]{};
        uint32_t cnt = 0u;
        int32_t cur = keyIdx;
        while (cur >= 0 && static_cast<uint32_t>(cur) < h.keyCount && cnt < MAX_KEY_DEPTH) {
            chain[cnt++] = h.keys[cur].name;
            cur = h.keys[cur].parentIdx;
        }
        appendTrunc(outBuf, cap, (hiveIdx == 4u) ? "\\Registry\\User\\" : "\\Registry\\Machine\\");
        for (int32_t i = static_cast<int32_t>(cnt) - 1; i >= 0; --i) {
            if (i < static_cast<int32_t>(cnt) - 1) appendTrunc(outBuf, cap, "\\");
            appendTrunc(outBuf, cap, chain[i]);
        }
    }

    bool isAncestorOrSelfLocked(uint8_t hiveIdx, int32_t ancestorIdx, int32_t descendantIdx) const noexcept {
        if (hiveIdx >= MAX_HIVES || ancestorIdx < 0 || descendantIdx < 0) return false;
        const auto& h = m_hives[hiveIdx];
        int32_t cur = descendantIdx;
        for (uint32_t depth = 0u; depth < MAX_KEY_DEPTH && cur >= 0 && static_cast<uint32_t>(cur) < h.keyCount; ++depth) {
            if (cur == ancestorIdx) return true;
            cur = h.keys[cur].parentIdx;
        }
        return false;
    }

    // Collect matching one-shot watchers under lock, then signal outside lock!
    struct PendingSignal {
        uint32_t ownerPid;
        uint64_t eventHandle;
    };

    uint32_t collectMatchingWatchersLocked(
        uint8_t hiveIdx,
        int32_t keyIdx,
        uint32_t changeBit,
        PendingSignal outSigs[MAX_NOTIFY_WATCHES]
    ) noexcept {
        uint32_t n = 0u;
        for (size_t i = 0; i < MAX_NOTIFY_WATCHES; ++i) {
            auto& w = m_watchers[i];
            if (!w.inUse || w.hiveIdx != hiveIdx) continue;
            if ((w.notifyFilter & changeBit) == 0u) continue;
            bool match = (w.keyIdx == keyIdx) ||
                         (w.watchSubtree && isAncestorOrSelfLocked(hiveIdx, w.keyIdx, keyIdx));
            if (match) {
                outSigs[n++] = PendingSignal{w.ownerPid, w.eventHandle};
                w.inUse = false; // Authentic one-shot RegNotifyChangeKeyValue!
                m_notificationsDelivered++;
            }
        }
        return n;
    }

    void firePendingSignalsUnlocked(const PendingSignal sigs[MAX_NOTIFY_WATCHES], uint32_t count) noexcept {
        if (!m_notifySignalSink || count == 0u) return;
        for (uint32_t i = 0u; i < count; ++i) {
            m_notifySignalSink(sigs[i].ownerPid, sigs[i].eventHandle);
        }
    }

    int32_t invokePreCallbacksUnlocked(
        uint32_t notifyClass,
        uint32_t callerPid,
        uint8_t hiveIdx,
        const char* keyPath,
        const char* valueName
    ) noexcept {
        CmCallbackSlot snap[MAX_CM_CALLBACKS]{};
        uint32_t snapCnt = 0u;
        {
            uint64_t f = m_lock.lockIrqSave();
            snapCnt = m_callbackCount;
            for (uint32_t i = 0; i < snapCnt && i < MAX_CM_CALLBACKS; ++i) snap[i] = m_callbacks[i];
            m_lock.unlockIrqRestore(f);
        }
        if (snapCnt == 0u) return 0;

        micant::abi::MicaCmCallbackInfo info{};
        info.notifyClass = notifyClass;
        info.callerPid   = callerPid;
        info.hiveIdx     = hiveIdx;
        info.status      = 0;
        info.keyPath     = keyPath;
        info.valueName   = valueName;

        uint64_t smapTok = m_smapLockSink ? m_smapLockSink(true, 0ULL) : 0ULL;
        int32_t verdict = 0;
        for (uint32_t i = 0; i < snapCnt; ++i) {
            if (!snap[i].inUse || !snap[i].fn) continue;
            __atomic_fetch_add(&m_callbackInvocations, 1u, __ATOMIC_RELAXED);
            int32_t st = snap[i].fn(snap[i].context, notifyClass, &info);
            if (st < 0) {
                __atomic_fetch_add(&m_callbackBlocks, 1u, __ATOMIC_RELAXED);
                verdict = st;
                break;
            }
        }
        if (m_smapLockSink) (void)m_smapLockSink(false, smapTok);
        return verdict;
    }

    bool checkKeyCustomSdLocked(uint8_t hiveIdx, int32_t keyIdx, uint32_t callerPid, uint32_t desiredAccess) const noexcept {
        if (!m_seCheckSink || callerPid == 0u || hiveIdx >= MAX_HIVES || keyIdx < 0) return true;
        const auto& k = m_hives[hiveIdx].keys[keyIdx];
        if (k.sdSlot < 0 || static_cast<size_t>(k.sdSlot) >= MAX_KEY_SDS) return true;
        const auto& sl = m_sdSlots[k.sdSlot];
        if (!sl.inUse) return true;
        return m_seCheckSink(callerPid, sl.sd, desiredAccess) == 0u;
    }

    // Recursively parse binary NT `nk` -> `lf`/`lh`/`li` -> `vk` cells with strict MAX_KEY_DEPTH guard
    void parseNkCellLocked(
        CmHive& hive,
        const uint8_t* hbin,
        size_t hbinSize,
        uint32_t cellOff,
        int32_t parentIdx,
        uint32_t depth
    ) noexcept {
        if (depth >= MAX_KEY_DEPTH) return;
        if (cellOff == 0xFFFFFFFFu || static_cast<size_t>(cellOff) + 80 > hbinSize) return;
        const uint8_t* cell = hbin + cellOff;
        int32_t csize = rdi32(cell);
        if (csize >= 0) return;
        size_t absSize = static_cast<size_t>(-csize);
        if (static_cast<size_t>(cellOff) + absSize > hbinSize || absSize < 80) return;

        if (cell[4] != 'n' || cell[5] != 'k') return;
        uint16_t flags         = rd16(cell + 6);
        uint32_t subkeyCount   = rd32(cell + 24);
        uint32_t subkeyListOff = rd32(cell + 32);
        uint32_t valueCount    = rd32(cell + 40);
        uint32_t valueListOff  = rd32(cell + 44);
        uint16_t nameLen       = rd16(cell + 76);

        char kname[48]{};
        if (static_cast<size_t>(80) + nameLen <= absSize) {
            if ((flags & 0x0020u) != 0) {
                size_t n = (nameLen < sizeof(kname) - 1) ? nameLen : (sizeof(kname) - 1);
                for (size_t i = 0; i < n; ++i) kname[i] = static_cast<char>(cell[80 + i]);
                kname[n] = '\0';
            } else {
                size_t chars = nameLen / 2;
                size_t n = (chars < sizeof(kname) - 1) ? chars : (sizeof(kname) - 1);
                for (size_t i = 0; i < n; ++i) kname[i] = static_cast<char>(cell[80 + i * 2]);
                kname[n] = '\0';
            }
        }

        int32_t myIdx = allocKeyNodeLocked(hive, parentIdx, kname);
        if (myIdx < 0) return;
        auto& node = hive.keys[myIdx];
        if ((flags & 0x0010u) != 0u) node.isSymlink = true; // KEY_SYM_LINK

        if (valueCount > 0 && valueListOff != 0xFFFFFFFFu &&
            static_cast<size_t>(valueListOff) + 4 + valueCount * 4 <= hbinSize) {
            const uint8_t* vl = hbin + valueListOff;
            for (uint32_t vi = 0; vi < valueCount && node.valueCount < MAX_VALS_PER_KEY; ++vi) {
                uint32_t vkOff = rd32(vl + 4 + vi * 4);
                if (vkOff == 0xFFFFFFFFu || static_cast<size_t>(vkOff) + 24 > hbinSize) continue;
                const uint8_t* vk = hbin + vkOff;
                int32_t vkSize = rdi32(vk);
                if (vkSize >= 0) continue;
                size_t vkAbs = static_cast<size_t>(-vkSize);
                if (static_cast<size_t>(vkOff) + vkAbs > hbinSize || vkAbs < 24) continue;
                if (vk[4] != 'v' || vk[5] != 'k') continue;

                uint16_t vNameLen   = rd16(vk + 6);
                uint32_t rawDataLen = rd32(vk + 8);
                uint32_t dataOff    = rd32(vk + 12);
                uint32_t dataType   = rd32(vk + 16);
                uint16_t vFlags     = rd16(vk + 20);

                auto& val = node.values[node.valueCount++];
                std::memset(&val, 0, sizeof(val));
                val.inUse = true;
                val.type  = dataType;

                if (vNameLen > 0 && static_cast<size_t>(24) + vNameLen <= vkAbs) {
                    if ((vFlags & 0x0001u) != 0) {
                        size_t n = (vNameLen < sizeof(val.name) - 1) ? vNameLen : (sizeof(val.name) - 1);
                        for (size_t k = 0; k < n; ++k) val.name[k] = static_cast<char>(vk[24 + k]);
                        val.name[n] = '\0';
                    } else {
                        size_t chars = vNameLen / 2;
                        size_t n = (chars < sizeof(val.name) - 1) ? chars : (sizeof(val.name) - 1);
                        for (size_t k = 0; k < n; ++k) val.name[k] = static_cast<char>(vk[24 + k * 2]);
                        val.name[n] = '\0';
                    }
                }

                if ((rawDataLen & 0x80000000u) != 0) {
                    uint32_t inlineLen = rawDataLen & 0x7FFFFFFFu;
                    if (inlineLen > 4) inlineLen = 4;
                    val.dataSize = inlineLen;
                    std::memcpy(val.data, &dataOff, inlineLen);
                } else if (rawDataLen > 0 && dataOff != 0xFFFFFFFFu &&
                           static_cast<size_t>(dataOff) + 4 <= hbinSize) {
                    const uint8_t* dc = hbin + dataOff;
                    int32_t dSize = rdi32(dc);
                    if (dSize < 0) {
                        size_t dAbs  = static_cast<size_t>(-dSize);
                        size_t avail = (dAbs > 4 && static_cast<size_t>(dataOff) + dAbs <= hbinSize) ? (dAbs - 4) : 0;
                        size_t copyLen = rawDataLen;
                        if (copyLen > avail) copyLen = avail;
                        if (copyLen > sizeof(val.data)) copyLen = sizeof(val.data);
                        std::memcpy(val.data, dc + 4, copyLen);
                        val.dataSize = static_cast<uint32_t>(copyLen);
                    }
                }
                hive.totalValuesLoaded++;
            }
        }

        if (subkeyCount > 0 && subkeyListOff != 0xFFFFFFFFu &&
            static_cast<size_t>(subkeyListOff) + 8 <= hbinSize) {
            const uint8_t* sl = hbin + subkeyListOff;
            int32_t slSize = rdi32(sl);
            if (slSize < 0) {
                uint16_t cnt = rd16(sl + 6);
                bool hasHint = ((sl[4] == 'l' && (sl[5] == 'f' || sl[5] == 'h')));
                size_t stride = hasHint ? 8 : 4;
                for (uint16_t si = 0; si < cnt; ++si) {
                    size_t entryPos = static_cast<size_t>(subkeyListOff) + 8 + si * stride;
                    if (entryPos + 4 > hbinSize) break;
                    uint32_t childNkOff = rd32(hbin + entryPos);
                    parseNkCellLocked(hive, hbin, hbinSize, childNkOff, myIdx, depth + 1u);
                }
            }
        }
    }

    struct HiveWriter {
        uint8_t* hbin;
        size_t   cap;
        size_t   pos{32};

        uint32_t allocCell(const void* payload, size_t payloadLen) noexcept {
            size_t rawLen  = 4 + payloadLen;
            size_t aligned = (rawLen + 7) & ~7ULL;
            if (pos + aligned + 4 > cap) return 0xFFFFFFFFu;
            uint32_t off = static_cast<uint32_t>(pos);
            wri32(hbin + pos, -static_cast<int32_t>(aligned));
            if (payload && payloadLen > 0) std::memcpy(hbin + pos + 4, payload, payloadLen);
            if (aligned > rawLen) std::memset(hbin + pos + rawLen, 0, aligned - rawLen);
            pos += aligned;
            return off;
        }
    };

    uint32_t serializeKeyRecursiveLocked(
        const CmHive& hive,
        int32_t keyIdx,
        uint32_t parentOff,
        HiveWriter& w,
        uint32_t depth
    ) const noexcept {
        if (depth >= MAX_KEY_DEPTH) return 0xFFFFFFFFu;
        const auto& k = hive.keys[keyIdx];
        if (!k.inUse || k.isVolatile) return 0xFFFFFFFFu; // Volatile keys are NEVER persisted to NTFS!

        size_t nameLen = 0;
        while (k.name[nameLen] && nameLen < 47) ++nameLen;

        uint8_t blankNk[128]{};
        uint32_t nkOff = w.allocCell(blankNk, 76 + nameLen);
        if (nkOff == 0xFFFFFFFFu) return 0xFFFFFFFFu;

        uint32_t childOffs[MAX_KEYS_PER_HIVE]{};
        char childHints[MAX_KEYS_PER_HIVE][4]{};
        uint32_t childCnt = 0;
        for (uint32_t i = 0; i < hive.keyCount; ++i) {
            if (hive.keys[i].inUse && !hive.keys[i].isVolatile && hive.keys[i].parentIdx == keyIdx) {
                uint32_t co = serializeKeyRecursiveLocked(hive, static_cast<int32_t>(i), nkOff, w, depth + 1u);
                if (co != 0xFFFFFFFFu) {
                    childOffs[childCnt] = co;
                    for (int h = 0; h < 4; ++h) {
                        childHints[childCnt][h] = hive.keys[i].name[h] ? hive.keys[i].name[h] : '\0';
                        if (!hive.keys[i].name[h]) break;
                    }
                    childCnt++;
                }
            }
        }

        uint32_t subkeyListOff = 0xFFFFFFFFu;
        if (childCnt > 0) {
            uint8_t lfBuf[4 + MAX_KEYS_PER_HIVE * 8]{};
            lfBuf[0] = 'l'; lfBuf[1] = 'f';
            wr16(lfBuf + 2, static_cast<uint16_t>(childCnt));
            for (uint32_t ci = 0; ci < childCnt; ++ci) {
                wr32(lfBuf + 4 + ci * 8, childOffs[ci]);
                std::memcpy(lfBuf + 4 + ci * 8 + 4, childHints[ci], 4);
            }
            subkeyListOff = w.allocCell(lfBuf, 4 + childCnt * 8);
        }

        uint32_t valOffs[MAX_VALS_PER_KEY]{};
        uint32_t valCnt = 0;
        for (uint32_t vi = 0; vi < k.valueCount && vi < MAX_VALS_PER_KEY; ++vi) {
            const auto& v = k.values[vi];
            if (!v.inUse) continue;
            size_t vnLen = 0;
            while (v.name[vnLen] && vnLen < 47) ++vnLen;

            uint32_t rawDataLen = 0;
            uint32_t dataOff = 0xFFFFFFFFu;
            if (v.dataSize <= 4 && v.type == CM_REG_DWORD) {
                rawDataLen = 0x80000000u | v.dataSize;
                uint32_t inlineVal = 0;
                std::memcpy(&inlineVal, v.data, v.dataSize);
                dataOff = inlineVal;
            } else if (v.dataSize > 0) {
                rawDataLen = v.dataSize;
                dataOff = w.allocCell(v.data, v.dataSize);
            }

            uint8_t vkBuf[80]{};
            vkBuf[0] = 'v'; vkBuf[1] = 'k';
            wr16(vkBuf + 2, static_cast<uint16_t>(vnLen));
            wr32(vkBuf + 4, rawDataLen);
            wr32(vkBuf + 8, dataOff);
            wr32(vkBuf + 12, v.type);
            wr16(vkBuf + 16, vnLen ? 0x0001u : 0x0000u);
            wr16(vkBuf + 18, 0);
            if (vnLen > 0) std::memcpy(vkBuf + 20, v.name, vnLen);

            uint32_t vo = w.allocCell(vkBuf, 20 + vnLen);
            if (vo != 0xFFFFFFFFu) valOffs[valCnt++] = vo;
        }

        uint32_t valListOff = 0xFFFFFFFFu;
        if (valCnt > 0) valListOff = w.allocCell(valOffs, valCnt * 4);

        uint8_t* nk = w.hbin + nkOff + 4;
        nk[0] = 'n'; nk[1] = 'k';
        uint16_t nkFlags = (parentOff == 0xFFFFFFFFu) ? 0x002Cu : 0x0020u;
        if (k.isSymlink) nkFlags |= 0x0010u;
        wr16(nk + 2, nkFlags);
        wr64(nk + 4, 133742400000000000ULL);
        wr32(nk + 12, 0);
        wr32(nk + 16, parentOff);
        wr32(nk + 20, childCnt);
        wr32(nk + 24, 0);
        wr32(nk + 28, subkeyListOff);
        wr32(nk + 32, 0xFFFFFFFFu);
        wr32(nk + 36, valCnt);
        wr32(nk + 40, valListOff);
        wr32(nk + 44, 0xFFFFFFFFu);
        wr32(nk + 48, 0xFFFFFFFFu);
        wr16(nk + 72, static_cast<uint16_t>(nameLen));
        wr16(nk + 74, 0);
        if (nameLen > 0) std::memcpy(nk + 76, k.name, nameLen);
        return nkOff;
    }

    bool loadSingleHiveLocked(size_t hiveIdx, const char* name, const char* ntfsPath) noexcept {
        auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
        if (!ntfs.isMounted()) return false;

        size_t bytesRead = 0;
        if (!ntfs.readFile(ntfsPath, s_hiveIoBuf, sizeof(s_hiveIoBuf), bytesRead) || bytesRead < 4096 + 32) {
            return false;
        }
        if (std::memcmp(s_hiveIoBuf, "regf", 4) != 0) return false;
        uint32_t storedCrc = rd32(s_hiveIoBuf + 0x1FC);
        uint32_t calcCrc   = computeRegfChecksum(s_hiveIoBuf);
        if (storedCrc != calcCrc) return false;

        uint32_t seq1        = rd32(s_hiveIoBuf + 4);
        uint32_t rootCellOff = rd32(s_hiveIoBuf + 36);
        uint32_t binsSize    = rd32(s_hiveIoBuf + 40);
        if (4096ULL + binsSize > bytesRead) binsSize = static_cast<uint32_t>(bytesRead - 4096);
        if (binsSize < 32 || std::memcmp(s_hiveIoBuf + 4096, "hbin", 4) != 0) return false;

        auto& h = m_hives[hiveIdx];
        std::memset(&h, 0, sizeof(h));
        copyTrunc(h.hiveName, sizeof(h.hiveName), name);
        copyTrunc(h.ntfsPath, sizeof(h.ntfsPath), ntfsPath);
        h.sequence       = seq1;
        h.headerChecksum = storedCrc;
        h.rawSizeBytes   = static_cast<uint32_t>(bytesRead);
        parseNkCellLocked(h, s_hiveIoBuf + 4096, binsSize, rootCellOff, -1, 0u);
        h.loaded = (h.keyCount > 0);
        return h.loaded;
    }

    int allocHandleLocked(uint8_t hiveIdx, int32_t keyIdx, uint32_t ownerPid, uint32_t grantedAccess) noexcept {
        for (size_t i = 1; i < MAX_KEY_HANDLES; ++i) {
            if (!m_handles[i].inUse) {
                m_handles[i].inUse         = true;
                m_handles[i].hiveIdx       = hiveIdx;
                m_handles[i].keyIdx        = keyIdx;
                m_handles[i].ownerPid      = ownerPid;
                m_handles[i].grantedAccess = grantedAccess;
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    bool resolveHiveAndStartKeyLocked(
        uint64_t rootHandle,
        const char* subKeyPath,
        uint8_t& outHiveIdx,
        int32_t& outStartKeyIdx,
        const char*& outRelPath
    ) const noexcept {
        outRelPath = subKeyPath ? subKeyPath : "";
        while (*outRelPath == '\\') ++outRelPath;

        if ((rootHandle & REG_KEY_HANDLE_TAG) != 0) {
            size_t hIdx = static_cast<size_t>(rootHandle & ~REG_KEY_HANDLE_TAG);
            if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) return false;
            outHiveIdx     = m_handles[hIdx].hiveIdx;
            outStartKeyIdx = m_handles[hIdx].keyIdx;
            return outHiveIdx < MAX_HIVES && m_hives[outHiveIdx].loaded &&
                   outStartKeyIdx >= 0 && m_hives[outHiveIdx].keys[outStartKeyIdx].inUse;
        }

        const char* p = outRelPath;
        auto stripPrefix = [&](const char* pref) -> bool {
            size_t n = 0;
            while (pref[n]) {
                if (toLower(p[n]) != toLower(pref[n])) return false;
                ++n;
            }
            if (p[n] == '\0' || p[n] == '\\') {
                p += n;
                if (*p == '\\') ++p;
                return true;
            }
            return false;
        };

        // HKEY_CURRENT_USER routes directly into mounted DEFAULT hive (4)
        if (rootHandle == HKEY_CURRENT_USER_VAL) {
            stripPrefix("HKCU");
            stripPrefix("HKEY_CURRENT_USER");
            outHiveIdx     = 4u;
            outStartKeyIdx = 0;
            outRelPath     = p;
            return m_hives[4].loaded;
        }

        // HKEY_USERS / \Registry\User\.DEFAULT -> DEFAULT hive (4)
        if (rootHandle == HKEY_USERS_VAL || stripPrefix("Registry\\User") || stripPrefix("HKU") || stripPrefix("HKEY_USERS")) {
            if (stripPrefix(".DEFAULT") || stripPrefix("DEFAULT") || *p == '\0') {
                outHiveIdx     = 4u;
                outStartKeyIdx = 0;
                outRelPath     = p;
                return m_hives[4].loaded;
            }
        }

        stripPrefix("Registry\\Machine");
        stripPrefix("HKLM");
        stripPrefix("HKEY_LOCAL_MACHINE");

        if (stripPrefix("SYSTEM"))   { outHiveIdx = 0u; outStartKeyIdx = 0; outRelPath = p; return m_hives[0].loaded; }
        if (stripPrefix("SOFTWARE")) { outHiveIdx = 1u; outStartKeyIdx = 0; outRelPath = p; return m_hives[1].loaded; }
        if (stripPrefix("SAM"))      { outHiveIdx = 2u; outStartKeyIdx = 0; outRelPath = p; return m_hives[2].loaded; }
        if (stripPrefix("SECURITY")) { outHiveIdx = 3u; outStartKeyIdx = 0; outRelPath = p; return m_hives[3].loaded; }
        if (stripPrefix("DEFAULT") || stripPrefix(".DEFAULT")) {
            outHiveIdx = 4u; outStartKeyIdx = 0; outRelPath = p; return m_hives[4].loaded;
        }
        return false;
    }

    bool flushHiveToNtfsLocked(uint8_t hiveIdx) noexcept {
        if (hiveIdx >= MAX_HIVES || !m_hives[hiveIdx].loaded) return false;
        auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
        if (!ntfs.isMounted()) return false;

        auto& h = m_hives[hiveIdx];
        std::memset(s_hiveIoBuf, 0, sizeof(s_hiveIoBuf));

        HiveWriter w{s_hiveIoBuf + 4096, sizeof(s_hiveIoBuf) - 4096, 32};
        uint32_t rootOff = serializeKeyRecursiveLocked(h, 0, 0xFFFFFFFFu, w, 0u);
        if (rootOff == 0xFFFFFFFFu) return false;

        size_t binSize = ((w.pos + 4 + 4095) / 4096) * 4096;
        if (binSize < 8192) binSize = 8192;
        if (4096 + binSize > sizeof(s_hiveIoBuf)) return false;

        size_t rem = binSize - w.pos;
        if (rem >= 4) wri32(w.hbin + w.pos, static_cast<int32_t>(rem));
        std::memcpy(w.hbin, "hbin", 4);
        wr32(w.hbin + 4, 0);
        wr32(w.hbin + 8, static_cast<uint32_t>(binSize));
        wr64(w.hbin + 20, 133742400000000000ULL);

        uint32_t nextSeq = h.sequence + 1;
        std::memcpy(s_hiveIoBuf, "regf", 4);
        wr32(s_hiveIoBuf + 4, nextSeq);
        wr32(s_hiveIoBuf + 8, nextSeq);
        wr64(s_hiveIoBuf + 12, 133742400000000000ULL);
        wr32(s_hiveIoBuf + 20, 1);
        wr32(s_hiveIoBuf + 24, 3);
        wr32(s_hiveIoBuf + 28, 0);
        wr32(s_hiveIoBuf + 32, 1);
        wr32(s_hiveIoBuf + 36, rootOff);
        wr32(s_hiveIoBuf + 40, static_cast<uint32_t>(binSize));
        wr32(s_hiveIoBuf + 44, 1);

        for (size_t i = 0; h.hiveName[i] && i < 30; ++i) {
            wr16(s_hiveIoBuf + 48 + i * 2, static_cast<uint16_t>(static_cast<unsigned char>(h.hiveName[i])));
        }
        uint32_t crc = computeRegfChecksum(s_hiveIoBuf);
        wr32(s_hiveIoBuf + 0x1FC, crc);

        size_t totalBytes = 4096 + binSize;
        if (!ntfs.writeFile(h.ntfsPath, s_hiveIoBuf, totalBytes)) return false;
        h.sequence       = nextSeq;
        h.headerChecksum = crc;
        h.rawSizeBytes   = static_cast<uint32_t>(totalBytes);
        h.flushCount++;
        return true;
    }

    static bool extractSymlinkTargetAscii(const CmKeyNode& node, char* outTarget, size_t cap) noexcept {
        if (!outTarget || cap == 0) return false;
        outTarget[0] = '\0';
        for (uint32_t i = 0; i < node.valueCount; ++i) {
            const auto& v = node.values[i];
            if (!v.inUse || !strCaseEq(v.name, "SymbolicLinkValue")) continue;
            if (v.dataSize == 0) return false;
            // Support both UTF-16LE (standard NT REG_LINK/REG_SZ) and ASCII encoding
            bool looksUtf16 = (v.dataSize >= 2 && v.data[1] == 0);
            if (looksUtf16) {
                size_t chars = v.dataSize / 2;
                size_t outLen = 0;
                for (size_t k = 0; k < chars && outLen + 1 < cap; ++k) {
                    uint16_t wc = static_cast<uint16_t>(v.data[k * 2] | (static_cast<uint16_t>(v.data[k * 2 + 1]) << 8));
                    if (wc == 0) break;
                    outTarget[outLen++] = (wc < 128) ? static_cast<char>(wc) : '?';
                }
                outTarget[outLen] = '\0';
                return outLen > 0;
            }
            size_t outLen = 0;
            while (outLen < v.dataSize && outLen + 1 < cap && v.data[outLen] != 0) {
                outTarget[outLen] = static_cast<char>(v.data[outLen]);
                ++outLen;
            }
            outTarget[outLen] = '\0';
            return outLen > 0;
        }
        return false;
    }

    void sortCallbacksDescendingLocked() noexcept {
        for (uint32_t i = 1; i < m_callbackCount; ++i) {
            CmCallbackSlot key = m_callbacks[i];
            int32_t j = static_cast<int32_t>(i) - 1;
            while (j >= 0 && m_callbacks[j].altitude < key.altitude) {
                m_callbacks[j + 1] = m_callbacks[j];
                --j;
            }
            m_callbacks[j + 1] = key;
        }
    }

public:
    static BareMetalConfigManager& get() noexcept {
        static BareMetalConfigManager instance;
        return instance;
    }

    void setExecutiveSinks(
        SeAccessCheckSinkFn seSink,
        NotifyEventSignalSinkFn notifySink,
        SmapLockSinkFn smapSink
    ) noexcept {
        m_seCheckSink      = seSink;
        m_notifySignalSink = notifySink;
        m_smapLockSink     = smapSink;
    }

    bool initializeFromNtfs() noexcept {
        uint64_t f = m_lock.lockIrqSave();
        std::memset(m_handles, 0, sizeof(m_handles));
        std::memset(m_hives, 0, sizeof(m_hives));
        std::memset(m_sdSlots, 0, sizeof(m_sdSlots));
        std::memset(m_watchers, 0, sizeof(m_watchers));
        std::memset(m_callbacks, 0, sizeof(m_callbacks));
        m_callbackCount          = 0u;
        m_notificationsDelivered = 0u;
        m_callbackInvocations    = 0u;
        m_callbackBlocks         = 0u;
        m_keysDeletedTotal       = 0u;
        m_initialized            = false;

        bool h0 = loadSingleHiveLocked(0, "SYSTEM",   "\\Windows\\System32\\config\\SYSTEM");
        bool h1 = loadSingleHiveLocked(1, "SOFTWARE", "\\Windows\\System32\\config\\SOFTWARE");
        bool h2 = loadSingleHiveLocked(2, "SAM",      "\\Windows\\System32\\config\\SAM");
        bool h3 = loadSingleHiveLocked(3, "SECURITY", "\\Windows\\System32\\config\\SECURITY");
        bool h4 = loadSingleHiveLocked(4, "DEFAULT",  "\\Windows\\System32\\config\\DEFAULT");
        m_initialized = (h0 || h1 || h2 || h3 || h4);
        m_lock.unlockIrqRestore(f);
        return m_initialized;
    }

    bool flushHiveToNtfs(uint8_t hiveIdx) noexcept {
        uint64_t f = m_lock.lockIrqSave();
        bool ok = flushHiveToNtfsLocked(hiveIdx);
        m_lock.unlockIrqRestore(f);
        return ok;
    }

    // Authentic Ring-0 WDK CmRegisterCallbackEx / CmUnRegisterCallback
    int32_t registerCallbackEx(
        micant::abi::MicaCmRegistryCallbackFn fn,
        uint32_t altitude,
        void* context,
        uint64_t* outCookie
    ) noexcept {
        if (!fn || altitude == 0u || !outCookie) return static_cast<int32_t>(0xC000000Du);
        uint64_t f = m_lock.lockIrqSave();
        if (m_callbackCount >= MAX_CM_CALLBACKS) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC000009Au);
        }
        uint64_t ck = m_nextCookie++;
        auto& sl = m_callbacks[m_callbackCount++];
        sl.inUse    = true;
        sl.altitude = altitude;
        sl.cookie   = ck;
        sl.context  = context;
        sl.fn       = fn;
        sortCallbacksDescendingLocked();
        m_lock.unlockIrqRestore(f);
        *outCookie = ck;
        return 0;
    }

    int32_t unregisterCallback(uint64_t cookie) noexcept {
        if (cookie == 0ULL) return static_cast<int32_t>(0xC000000Du);
        uint64_t f = m_lock.lockIrqSave();
        for (uint32_t i = 0; i < m_callbackCount; ++i) {
            if (m_callbacks[i].inUse && m_callbacks[i].cookie == cookie) {
                for (uint32_t j = i; j + 1 < m_callbackCount; ++j) m_callbacks[j] = m_callbacks[j + 1];
                m_callbacks[m_callbackCount - 1] = CmCallbackSlot{};
                m_callbackCount--;
                m_lock.unlockIrqRestore(f);
                return 0;
            }
        }
        m_lock.unlockIrqRestore(f);
        return static_cast<int32_t>(0xC000000Du);
    }

    bool openOrCreateKeyEx(
        uint64_t rootHandle,
        const char* subKeyPath,
        bool createMissing,
        uint32_t options,
        uint32_t desiredAccess,
        const char* symlinkTarget,
        uint32_t callerPid,
        uint64_t& outHandle,
        uint32_t& outDisposition,
        int32_t& outStatus
    ) noexcept {
        outHandle      = 0;
        outDisposition = CM_REG_OPENED_EXISTING_KEY;
        outStatus      = 0;

        // Pre-invoke Ring-0 CmRegisterCallbackEx before creating a key (with full canonical path!)
        if (createMissing) {
            char cbPath[192]{};
            if ((rootHandle & REG_KEY_HANDLE_TAG) != 0) {
                uint64_t f0 = m_lock.lockIrqSave();
                size_t hIdx = static_cast<size_t>(rootHandle & ~REG_KEY_HANDLE_TAG);
                if (hIdx > 0 && hIdx < MAX_KEY_HANDLES && m_handles[hIdx].inUse) {
                    buildKeyFullPathLocked(m_handles[hIdx].hiveIdx, m_handles[hIdx].keyIdx, cbPath, sizeof(cbPath));
                    if (subKeyPath && subKeyPath[0]) {
                        appendTrunc(cbPath, sizeof(cbPath), "\\");
                        appendTrunc(cbPath, sizeof(cbPath), subKeyPath);
                    }
                }
                m_lock.unlockIrqRestore(f0);
            } else {
                copyTrunc(cbPath, sizeof(cbPath), subKeyPath ? subKeyPath : "");
            }
            int32_t cbSt = invokePreCallbacksUnlocked(
                micant::abi::MICA_REG_NT_PRE_CREATE_KEY, callerPid, 0u, cbPath, nullptr
            );
            if (cbSt < 0) {
                outStatus = cbSt;
                return false;
            }
        }

        PendingSignal pendingSigs[MAX_NOTIFY_WATCHES]{};
        uint32_t pendingCnt = 0u;

        uint64_t f = m_lock.lockIrqSave();

        uint64_t curRoot = rootHandle;
        char pathBuf[192]{};
        copyTrunc(pathBuf, sizeof(pathBuf), subKeyPath ? subKeyPath : "");

        uint8_t hiveIdx   = 0;
        int32_t curKeyIdx = -1;
        bool createdAny   = false;
        bool createdVolatile = false;
        bool openLinkOnly = (options & micant::abi::MICA_REG_OPTION_OPEN_LINK) != 0u;
        bool wantLink     = (options & micant::abi::MICA_REG_OPTION_CREATE_LINK) != 0u;
        bool wantVolatile = (options & micant::abi::MICA_REG_OPTION_VOLATILE) != 0u;

        for (uint32_t hop = 0u; hop <= MAX_SYMLINK_HOPS; ++hop) {
            const char* rel = nullptr;
            if (!resolveHiveAndStartKeyLocked(curRoot, pathBuf, hiveIdx, curKeyIdx, rel)) {
                outStatus = static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
                m_lock.unlockIrqRestore(f);
                return false;
            }

            auto& h = m_hives[hiveIdx];
            bool redirected = false;

            while (*rel) {
                while (*rel == '\\') ++rel;
                if (*rel == '\0') break;
                char seg[48]{};
                size_t slen = 0;
                while (*rel && *rel != '\\' && slen + 1 < sizeof(seg)) seg[slen++] = *rel++;
                seg[slen] = '\0';
                while (*rel && *rel != '\\') ++rel;
                bool isLeaf = (*rel == '\0');

                int32_t nextIdx = findChildKeyLocked(h, curKeyIdx, seg);
                if (nextIdx < 0) {
                    if (!createMissing) {
                        outStatus = static_cast<int32_t>(0xC0000034u);
                        m_lock.unlockIrqRestore(f);
                        return false;
                    }
                    // Enforce parent custom SD before creating subkey!
                    if (!checkKeyCustomSdLocked(hiveIdx, curKeyIdx, callerPid, micant::abi::MICA_KEY_CREATE_SUB_KEY)) {
                        outStatus = static_cast<int32_t>(0xC0000022u);
                        m_lock.unlockIrqRestore(f);
                        return false;
                    }
                    nextIdx = allocKeyNodeLocked(h, curKeyIdx, seg);
                    if (nextIdx < 0) {
                        outStatus = static_cast<int32_t>(0xC000009Au);
                        m_lock.unlockIrqRestore(f);
                        return false;
                    }
                    if (wantVolatile || h.keys[curKeyIdx].isVolatile) {
                        h.keys[nextIdx].isVolatile = true;
                        createdVolatile = true;
                    }
                    if (isLeaf && wantLink) {
                        h.keys[nextIdx].isSymlink = true;
                        if (symlinkTarget && symlinkTarget[0]) {
                            auto& lv = h.keys[nextIdx].values[h.keys[nextIdx].valueCount++];
                            std::memset(&lv, 0, sizeof(lv));
                            lv.inUse = true;
                            copyTrunc(lv.name, sizeof(lv.name), "SymbolicLinkValue");
                            lv.type = CM_REG_LINK;
                            // Store UTF-16LE SymbolicLinkValue (standard Windows NT format)
                            size_t wlen = 0;
                            for (size_t k = 0; symlinkTarget[k] && (wlen + 2) <= sizeof(lv.data); ++k) {
                                lv.data[wlen++] = static_cast<uint8_t>(symlinkTarget[k]);
                                lv.data[wlen++] = 0u;
                            }
                            lv.dataSize = static_cast<uint32_t>(wlen);
                        }
                    }
                    createdAny = true;
                } else {
                    // Existing key: follow Registry Symbolic Link unless REG_OPTION_OPEN_LINK on leaf!
                    if (h.keys[nextIdx].isSymlink && !(isLeaf && openLinkOnly)) {
                        if (hop >= MAX_SYMLINK_HOPS) {
                            outStatus = static_cast<int32_t>(0xC0000102u); // Cycle detected!
                            m_lock.unlockIrqRestore(f);
                            return false;
                        }
                        char target[128]{};
                        if (!extractSymlinkTargetAscii(h.keys[nextIdx], target, sizeof(target))) {
                            outStatus = static_cast<int32_t>(0xC0000034u);
                            m_lock.unlockIrqRestore(f);
                            return false;
                        }
                        char nextPath[192]{};
                        copyTrunc(nextPath, sizeof(nextPath), target);
                        if (*rel != '\0') {
                            appendTrunc(nextPath, sizeof(nextPath), "\\");
                            while (*rel == '\\') ++rel;
                            appendTrunc(nextPath, sizeof(nextPath), rel);
                        }
                        copyTrunc(pathBuf, sizeof(pathBuf), nextPath);
                        curRoot = HKEY_LOCAL_MACHINE_VAL;
                        redirected = true;
                        break;
                    }
                }
                curKeyIdx = nextIdx;
            }

            if (!redirected) break;
        }

        // Enforce target key custom Security Descriptor on open/create!
        uint32_t reqAcc = desiredAccess ? desiredAccess : (createMissing ? micant::abi::MICA_KEY_WRITE : micant::abi::MICA_KEY_READ);
        if (!createdAny && !checkKeyCustomSdLocked(hiveIdx, curKeyIdx, callerPid, reqAcc)) {
            outStatus = static_cast<int32_t>(0xC0000022u); // STATUS_ACCESS_DENIED
            m_lock.unlockIrqRestore(f);
            return false;
        }

        if (createdAny) {
            outDisposition = CM_REG_CREATED_NEW_KEY;
            if (!createdVolatile) {
                (void)flushHiveToNtfsLocked(hiveIdx);
            }
            pendingCnt = collectMatchingWatchersLocked(
                hiveIdx, curKeyIdx, micant::abi::MICA_REG_NOTIFY_CHANGE_NAME, pendingSigs
            );
        }

        int hIdx = allocHandleLocked(hiveIdx, curKeyIdx, callerPid, reqAcc);
        if (hIdx < 0) {
            outStatus = static_cast<int32_t>(0xC000009Au);
            m_lock.unlockIrqRestore(f);
            return false;
        }
        outHandle = REG_KEY_HANDLE_TAG | static_cast<uint64_t>(hIdx);
        m_lock.unlockIrqRestore(f);

        firePendingSignalsUnlocked(pendingSigs, pendingCnt);
        return true;
    }

    // Legacy 5-argument signature preserved 100% backward-compatible for existing NtOpenKey/NtCreateKey callers!
    bool openOrCreateKey(
        uint64_t rootHandle,
        const char* subKeyPath,
        bool createMissing,
        uint64_t& outHandle,
        uint32_t& outDisposition,
        uint32_t callerPid = 0u
    ) noexcept {
        int32_t st = 0;
        return openOrCreateKeyEx(
            rootHandle, subKeyPath, createMissing,
            micant::abi::MICA_REG_OPTION_NON_VOLATILE, 0u, nullptr,
            callerPid, outHandle, outDisposition, st
        );
    }

    bool queryValue(
        uint64_t hKey,
        const char* valueName,
        uint32_t& outType,
        void* outBuf,
        uint32_t& inOutLen
    ) const noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return false;
        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return false;
        }
        const auto& h = m_hives[m_handles[hIdx].hiveIdx];
        const auto& k = h.keys[m_handles[hIdx].keyIdx];
        if (!k.inUse) { m_lock.unlockIrqRestore(f); return false; }
        const char* target = valueName ? valueName : "";

        for (uint32_t i = 0; i < k.valueCount; ++i) {
            if (k.values[i].inUse && strCaseEq(k.values[i].name, target)) {
                outType = k.values[i].type;
                uint32_t need = k.values[i].dataSize;
                if (!outBuf) {
                    inOutLen = need;
                    m_lock.unlockIrqRestore(f);
                    return true;
                }
                uint32_t cp = (inOutLen < need) ? inOutLen : need;
                if (cp > 0) std::memcpy(outBuf, k.values[i].data, cp);
                inOutLen = need;
                m_lock.unlockIrqRestore(f);
                return true;
            }
        }
        m_lock.unlockIrqRestore(f);
        return false;
    }

    bool setValueEx(
        uint64_t hKey,
        const char* valueName,
        uint32_t type,
        const void* data,
        uint32_t dataLen,
        uint32_t callerPid,
        int32_t& outStatus
    ) noexcept {
        outStatus = 0;
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) { outStatus = static_cast<int32_t>(0xC0000008u); return false; }

        char fullPath[160]{};
        uint8_t hiveIdx = 0u;
        int32_t keyIdx  = -1;
        {
            uint64_t f = m_lock.lockIrqSave();
            size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
            if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
                m_lock.unlockIrqRestore(f);
                outStatus = static_cast<int32_t>(0xC0000008u);
                return false;
            }
            hiveIdx = m_handles[hIdx].hiveIdx;
            keyIdx  = m_handles[hIdx].keyIdx;
            if (!m_hives[hiveIdx].keys[keyIdx].inUse) {
                m_lock.unlockIrqRestore(f);
                outStatus = static_cast<int32_t>(0xC0000008u);
                return false;
            }
            buildKeyFullPathLocked(hiveIdx, keyIdx, fullPath, sizeof(fullPath));
            m_lock.unlockIrqRestore(f);
        }

        // Invoke Ring-0 CmRegisterCallbackEx Pre-Op (unlocked & SMAP-locked!)
        int32_t cbSt = invokePreCallbacksUnlocked(
            micant::abi::MICA_REG_NT_PRE_SET_VALUE_KEY, callerPid, hiveIdx, fullPath, valueName ? valueName : ""
        );
        if (cbSt < 0) {
            outStatus = cbSt;
            return false;
        }

        PendingSignal pendingSigs[MAX_NOTIFY_WATCHES]{};
        uint32_t pendingCnt = 0u;

        uint64_t f = m_lock.lockIrqSave();
        auto& h = m_hives[hiveIdx];
        auto& k = h.keys[keyIdx];
        if (!k.inUse) {
            m_lock.unlockIrqRestore(f);
            outStatus = static_cast<int32_t>(0xC0000008u);
            return false;
        }
        if (!checkKeyCustomSdLocked(hiveIdx, keyIdx, callerPid, micant::abi::MICA_KEY_SET_VALUE)) {
            m_lock.unlockIrqRestore(f);
            outStatus = static_cast<int32_t>(0xC0000022u);
            return false;
        }

        const char* target = valueName ? valueName : "";
        CmValue* slot = nullptr;
        for (uint32_t i = 0; i < k.valueCount; ++i) {
            if (k.values[i].inUse && strCaseEq(k.values[i].name, target)) { slot = &k.values[i]; break; }
        }
        if (!slot) {
            for (uint32_t i = 0; i < k.valueCount; ++i) {
                if (!k.values[i].inUse) { slot = &k.values[i]; break; }
            }
            if (!slot) {
                if (k.valueCount >= MAX_VALS_PER_KEY) {
                    m_lock.unlockIrqRestore(f);
                    outStatus = static_cast<int32_t>(0xC000009Au);
                    return false;
                }
                slot = &k.values[k.valueCount++];
            }
            std::memset(slot, 0, sizeof(*slot));
            slot->inUse = true;
            copyTrunc(slot->name, sizeof(slot->name), target);
        }

        slot->type = type;
        uint32_t cp = (dataLen > sizeof(slot->data)) ? static_cast<uint32_t>(sizeof(slot->data)) : dataLen;
        if (cp > 0 && data) std::memcpy(slot->data, data, cp);
        slot->dataSize = cp;

        bool ok = k.isVolatile ? true : flushHiveToNtfsLocked(hiveIdx);
        if (ok) {
            pendingCnt = collectMatchingWatchersLocked(
                hiveIdx, keyIdx, micant::abi::MICA_REG_NOTIFY_CHANGE_LAST_SET, pendingSigs
            );
        } else {
            outStatus = static_cast<int32_t>(0xC0000001u);
        }
        m_lock.unlockIrqRestore(f);

        firePendingSignalsUnlocked(pendingSigs, pendingCnt);
        return ok;
    }

    bool setValue(uint64_t hKey, const char* valueName, uint32_t type, const void* data, uint32_t dataLen, uint32_t callerPid = 0u) noexcept {
        int32_t st = 0;
        return setValueEx(hKey, valueName, type, data, dataLen, callerPid, st);
    }

    bool deleteValue(uint64_t hKey, const char* valueName, uint32_t callerPid = 0u) noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return false;
        char fullPath[160]{};
        uint8_t hiveIdx = 0u;
        int32_t keyIdx  = -1;
        {
            uint64_t f = m_lock.lockIrqSave();
            size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
            if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
                m_lock.unlockIrqRestore(f);
                return false;
            }
            hiveIdx = m_handles[hIdx].hiveIdx;
            keyIdx  = m_handles[hIdx].keyIdx;
            buildKeyFullPathLocked(hiveIdx, keyIdx, fullPath, sizeof(fullPath));
            m_lock.unlockIrqRestore(f);
        }
        if (invokePreCallbacksUnlocked(micant::abi::MICA_REG_NT_PRE_DELETE_VALUE_KEY, callerPid, hiveIdx, fullPath, valueName ? valueName : "") < 0) {
            return false;
        }

        PendingSignal pendingSigs[MAX_NOTIFY_WATCHES]{};
        uint32_t pendingCnt = 0u;

        uint64_t f = m_lock.lockIrqSave();
        auto& h = m_hives[hiveIdx];
        auto& k = h.keys[keyIdx];
        if (!k.inUse || !checkKeyCustomSdLocked(hiveIdx, keyIdx, callerPid, micant::abi::MICA_KEY_SET_VALUE)) {
            m_lock.unlockIrqRestore(f);
            return false;
        }
        const char* target = valueName ? valueName : "";
        for (uint32_t i = 0; i < k.valueCount; ++i) {
            if (k.values[i].inUse && strCaseEq(k.values[i].name, target)) {
                k.values[i].inUse = false;
                bool ok = k.isVolatile ? true : flushHiveToNtfsLocked(hiveIdx);
                if (ok) {
                    pendingCnt = collectMatchingWatchersLocked(
                        hiveIdx, keyIdx, micant::abi::MICA_REG_NOTIFY_CHANGE_LAST_SET, pendingSigs
                    );
                }
                m_lock.unlockIrqRestore(f);
                firePendingSignalsUnlocked(pendingSigs, pendingCnt);
                return ok;
            }
        }
        m_lock.unlockIrqRestore(f);
        return false;
    }

    int32_t deleteKey(uint64_t hKey, uint32_t callerPid) noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return static_cast<int32_t>(0xC0000008u);
        char fullPath[160]{};
        uint8_t hiveIdx = 0u;
        int32_t keyIdx  = -1;
        {
            uint64_t f = m_lock.lockIrqSave();
            size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
            if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
                m_lock.unlockIrqRestore(f);
                return static_cast<int32_t>(0xC0000008u);
            }
            hiveIdx = m_handles[hIdx].hiveIdx;
            keyIdx  = m_handles[hIdx].keyIdx;
            if (keyIdx <= 0 || !m_hives[hiveIdx].keys[keyIdx].inUse) {
                m_lock.unlockIrqRestore(f);
                return static_cast<int32_t>(0xC0000121u); // STATUS_CANNOT_DELETE (hive root)
            }
            buildKeyFullPathLocked(hiveIdx, keyIdx, fullPath, sizeof(fullPath));
            m_lock.unlockIrqRestore(f);
        }

        int32_t cbSt = invokePreCallbacksUnlocked(
            micant::abi::MICA_REG_NT_PRE_DELETE_KEY, callerPid, hiveIdx, fullPath, nullptr
        );
        if (cbSt < 0) return cbSt;

        PendingSignal pendingSigs[MAX_NOTIFY_WATCHES]{};
        uint32_t pendingCnt = 0u;

        uint64_t f = m_lock.lockIrqSave();
        auto& h = m_hives[hiveIdx];
        auto& k = h.keys[keyIdx];
        if (!k.inUse) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000008u);
        }
        if (!checkKeyCustomSdLocked(hiveIdx, keyIdx, callerPid, micant::abi::MICA_KEY_DELETE)) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000022u);
        }
        // Authentic Windows NT rule: cannot delete a key that still has active subkeys!
        for (uint32_t i = 0; i < h.keyCount; ++i) {
            if (h.keys[i].inUse && h.keys[i].parentIdx == keyIdx) {
                m_lock.unlockIrqRestore(f);
                return static_cast<int32_t>(0xC0000121u); // STATUS_CANNOT_DELETE
            }
        }
        int32_t parentIdx = k.parentIdx;
        bool wasVolatile  = k.isVolatile;
        if (k.sdSlot >= 0 && static_cast<size_t>(k.sdSlot) < MAX_KEY_SDS) {
            m_sdSlots[k.sdSlot] = CmKeySdSlot{};
            k.sdSlot = -1;
        }
        k.inUse = false;
        m_keysDeletedTotal++;
        if (!wasVolatile) (void)flushHiveToNtfsLocked(hiveIdx);
        if (parentIdx >= 0) {
            pendingCnt = collectMatchingWatchersLocked(
                hiveIdx, parentIdx, micant::abi::MICA_REG_NOTIFY_CHANGE_NAME, pendingSigs
            );
        }
        m_lock.unlockIrqRestore(f);

        firePendingSignalsUnlocked(pendingSigs, pendingCnt);
        return 0;
    }

    int32_t queryKey(uint64_t hKey, micant::abi::MicaCmQueryKeyReq& req) const noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return static_cast<int32_t>(0xC0000008u);
        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000008u);
        }
        uint8_t hiveIdx = m_handles[hIdx].hiveIdx;
        int32_t keyIdx  = m_handles[hIdx].keyIdx;
        const auto& h = m_hives[hiveIdx];
        const auto& k = h.keys[keyIdx];
        if (!k.inUse) { m_lock.unlockIrqRestore(f); return static_cast<int32_t>(0xC0000008u); }

        uint32_t subCnt = 0u, valCnt = 0u;
        for (uint32_t i = 0; i < h.keyCount; ++i) {
            if (h.keys[i].inUse && h.keys[i].parentIdx == keyIdx) subCnt++;
        }
        for (uint32_t i = 0; i < k.valueCount; ++i) {
            if (k.values[i].inUse) valCnt++;
        }
        req.outSubKeyCount  = subCnt;
        req.outValueCount   = valCnt;
        req.outIsVolatile   = k.isVolatile ? 1u : 0u;
        req.outIsSymlink    = k.isSymlink ? 1u : 0u;
        req.outHiveIdx      = hiveIdx;
        req.outHasCustomSd  = (k.sdSlot >= 0) ? 1u : 0u;
        req.outHiveSequence = h.sequence;
        copyTrunc(req.outKeyName, sizeof(req.outKeyName), k.name);
        m_lock.unlockIrqRestore(f);
        return 0;
    }

    int32_t registerNotifyWatcher(
        uint64_t hKey,
        uint64_t eventHandle,
        bool watchSubtree,
        uint32_t notifyFilter,
        uint32_t ownerPid
    ) noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0 || eventHandle == 0ULL || notifyFilter == 0u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000008u);
        }
        for (size_t i = 0; i < MAX_NOTIFY_WATCHES; ++i) {
            if (!m_watchers[i].inUse) {
                m_watchers[i].inUse        = true;
                m_watchers[i].hiveIdx      = m_handles[hIdx].hiveIdx;
                m_watchers[i].keyIdx       = m_handles[hIdx].keyIdx;
                m_watchers[i].watchSubtree = watchSubtree;
                m_watchers[i].notifyFilter = notifyFilter;
                m_watchers[i].eventHandle  = eventHandle;
                m_watchers[i].ownerPid     = ownerPid;
                m_lock.unlockIrqRestore(f);
                return 0;
            }
        }
        m_lock.unlockIrqRestore(f);
        return static_cast<int32_t>(0xC000009Au);
    }

    int32_t setKeySecurity(uint64_t hKey, const micant::abi::MicaSecurityDescriptor& sd, uint32_t callerPid) noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return static_cast<int32_t>(0xC0000008u);
        PendingSignal pendingSigs[MAX_NOTIFY_WATCHES]{};
        uint32_t pendingCnt = 0u;

        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000008u);
        }
        uint8_t hiveIdx = m_handles[hIdx].hiveIdx;
        int32_t keyIdx  = m_handles[hIdx].keyIdx;
        auto& k = m_hives[hiveIdx].keys[keyIdx];
        if (!k.inUse) { m_lock.unlockIrqRestore(f); return static_cast<int32_t>(0xC0000008u); }
        if (!checkKeyCustomSdLocked(hiveIdx, keyIdx, callerPid, micant::abi::MICA_ACCESS_WRITE_DAC)) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000022u);
        }
        int8_t slotIdx = k.sdSlot;
        if (slotIdx < 0) {
            for (size_t i = 0; i < MAX_KEY_SDS; ++i) {
                if (!m_sdSlots[i].inUse) { slotIdx = static_cast<int8_t>(i); break; }
            }
            if (slotIdx < 0) { m_lock.unlockIrqRestore(f); return static_cast<int32_t>(0xC000009Au); }
            k.sdSlot = slotIdx;
        }
        m_sdSlots[slotIdx].inUse   = true;
        m_sdSlots[slotIdx].hiveIdx = hiveIdx;
        m_sdSlots[slotIdx].keyIdx  = keyIdx;
        m_sdSlots[slotIdx].sd      = sd;
        pendingCnt = collectMatchingWatchersLocked(
            hiveIdx, keyIdx, micant::abi::MICA_REG_NOTIFY_CHANGE_SECURITY, pendingSigs
        );
        m_lock.unlockIrqRestore(f);

        firePendingSignalsUnlocked(pendingSigs, pendingCnt);
        return 0;
    }

    int32_t queryKeySecurity(uint64_t hKey, micant::abi::MicaSecurityDescriptor& outSd) const noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return static_cast<int32_t>(0xC0000008u);
        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000008u);
        }
        const auto& k = m_hives[m_handles[hIdx].hiveIdx].keys[m_handles[hIdx].keyIdx];
        if (!k.inUse || k.sdSlot < 0 || static_cast<size_t>(k.sdSlot) >= MAX_KEY_SDS || !m_sdSlots[k.sdSlot].inUse) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC0000034u);
        }
        outSd = m_sdSlots[k.sdSlot].sd;
        m_lock.unlockIrqRestore(f);
        return 0;
    }

    bool enumValue(
        uint64_t hKey,
        uint32_t index,
        char* outName,
        size_t nameCap,
        uint32_t& outType,
        void* outData,
        uint32_t& inOutDataLen
    ) const noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return false;
        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return false;
        }
        const auto& h = m_hives[m_handles[hIdx].hiveIdx];
        const auto& k = h.keys[m_handles[hIdx].keyIdx];

        uint32_t seen = 0;
        for (uint32_t i = 0; i < k.valueCount; ++i) {
            if (!k.values[i].inUse) continue;
            if (seen == index) {
                copyTrunc(outName, nameCap, k.values[i].name);
                outType = k.values[i].type;
                uint32_t need = k.values[i].dataSize;
                if (outData && inOutDataLen > 0) {
                    uint32_t cp = (inOutDataLen < need) ? inOutDataLen : need;
                    if (cp > 0) std::memcpy(outData, k.values[i].data, cp);
                }
                inOutDataLen = need;
                m_lock.unlockIrqRestore(f);
                return true;
            }
            seen++;
        }
        m_lock.unlockIrqRestore(f);
        return false;
    }

    bool enumSubKey(uint64_t hKey, uint32_t index, char* outName, size_t nameCap) const noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return false;
        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return false;
        }
        const auto& h = m_hives[m_handles[hIdx].hiveIdx];
        int32_t parentIdx = m_handles[hIdx].keyIdx;

        uint32_t seen = 0;
        for (uint32_t i = 0; i < h.keyCount; ++i) {
            if (h.keys[i].inUse && h.keys[i].parentIdx == parentIdx) {
                if (seen == index) {
                    copyTrunc(outName, nameCap, h.keys[i].name);
                    m_lock.unlockIrqRestore(f);
                    return true;
                }
                seen++;
            }
        }
        m_lock.unlockIrqRestore(f);
        return false;
    }

    bool flushKey(uint64_t hKey) noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return false;
        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return false;
        }
        bool ok = flushHiveToNtfsLocked(m_handles[hIdx].hiveIdx);
        m_lock.unlockIrqRestore(f);
        return ok;
    }

    bool closeKey(uint64_t hKey) noexcept {
        if ((hKey & REG_KEY_HANDLE_TAG) == 0) return false;
        uint64_t f = m_lock.lockIrqSave();
        size_t hIdx = static_cast<size_t>(hKey & ~REG_KEY_HANDLE_TAG);
        if (hIdx == 0 || hIdx >= MAX_KEY_HANDLES || !m_handles[hIdx].inUse) {
            m_lock.unlockIrqRestore(f);
            return false;
        }
        m_handles[hIdx].inUse = false;
        m_lock.unlockIrqRestore(f);
        return true;
    }

    void releaseProcessResources(uint32_t pid) noexcept {
        if (pid == 0u) return;
        uint64_t f = m_lock.lockIrqSave();
        for (size_t i = 1; i < MAX_KEY_HANDLES; ++i) {
            if (m_handles[i].inUse && m_handles[i].ownerPid == pid) {
                m_handles[i].inUse = false;
            }
        }
        for (size_t i = 0; i < MAX_NOTIFY_WATCHES; ++i) {
            if (m_watchers[i].inUse && m_watchers[i].ownerPid == pid) {
                m_watchers[i].inUse = false;
            }
        }
        m_lock.unlockIrqRestore(f);
    }

    void fillTelemetry(micant::abi::MicaCmLdrTelemetry& tel) const noexcept {
        uint64_t f = m_lock.lockIrqSave();
        uint32_t mask = 0u, hCnt = 0u, kTot = 0u, vTot = 0u, volCnt = 0u, symCnt = 0u, flTot = 0u;
        for (size_t hi = 0; hi < MAX_HIVES; ++hi) {
            if (!m_hives[hi].loaded) continue;
            mask |= (1u << hi);
            hCnt++;
            flTot += m_hives[hi].flushCount;
            for (uint32_t ki = 0; ki < m_hives[hi].keyCount; ++ki) {
                const auto& k = m_hives[hi].keys[ki];
                if (!k.inUse) continue;
                kTot++;
                if (k.isVolatile) volCnt++;
                if (k.isSymlink)  symCnt++;
                for (uint32_t vi = 0; vi < k.valueCount; ++vi) {
                    if (k.values[vi].inUse) vTot++;
                }
            }
        }
        uint32_t actH = 0u, actSd = 0u, actW = 0u;
        for (size_t i = 1; i < MAX_KEY_HANDLES; ++i) if (m_handles[i].inUse) actH++;
        for (size_t i = 0; i < MAX_KEY_SDS; ++i)     if (m_sdSlots[i].inUse) actSd++;
        for (size_t i = 0; i < MAX_NOTIFY_WATCHES; ++i) if (m_watchers[i].inUse) actW++;

        tel.cmLoadedHivesMask        = mask;
        tel.cmLoadedHiveCount        = hCnt;
        tel.cmTotalKeys              = kTot;
        tel.cmTotalValues            = vTot;
        tel.cmActiveKeyHandles       = actH;
        tel.cmVolatileKeysActive     = volCnt;
        tel.cmSymlinkKeysActive      = symCnt;
        tel.cmCustomSdKeysActive     = actSd;
        tel.cmActiveNotifyWatchers   = actW;
        tel.cmNotificationsDelivered = m_notificationsDelivered;
        tel.cmRegisteredCallbacks    = m_callbackCount;
        tel.cmCallbackInvocations    = __atomic_load_n(&m_callbackInvocations, __ATOMIC_RELAXED);
        tel.cmCallbackBlocks         = __atomic_load_n(&m_callbackBlocks, __ATOMIC_RELAXED);
        tel.cmKeysDeletedTotal       = m_keysDeletedTotal;
        tel.cmHiveFlushesTotal       = flTot;
        m_lock.unlockIrqRestore(f);
    }

    [[nodiscard]] bool isInitialized() const noexcept { return m_initialized; }
    [[nodiscard]] const CmHive* getHive(size_t idx) const noexcept {
        return (idx < MAX_HIVES) ? &m_hives[idx] : nullptr;
    }
};

} // namespace micant::km::cm_baremetal
