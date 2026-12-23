#pragma once
/**
 * @file evtlog_baremetal.hpp
 * @brief Freestanding Ring-0 Windows Event Log Executive Engine & Hardware UUID
 *        Generator for MicaNT (Milestone 72).
 *
 * SMP-safe (IRQ-disabling spinlock), zero host STL, zero dynamic heap leaks:
 *  - 4 Canonical Windows NT Channels pre-seeded at boot:
 *      0: System       (kernel/driver events + IoWriteErrorLogEntry sink!)
 *      1: Application  (user-mode apps & services)
 *      2: Security     (SRM / LSA auditing)
 *      3: Setup        (sysroot / installation)
 *  - 64-entry circular record buffer per channel with monotonic record numbers
 *  - 64-slot per-PID Handle Table (disjoint tag MICA_EVTLOG_HANDLE_TAG = 0x5A000000)
 *  - Full Win32 classic (RegisterEventSource / OpenEventLog / ReportEvent /
 *    ReadEventLog / GetNumberOfEventLogRecords / GetOldestEventLogRecord /
 *    ClearEventLog) & modern wevtapi.dll (EvtOpenChannelEnum / EvtOpenLog /
 *    EvtGetLogInfo / EvtQuery / EvtNext / EvtRender / EvtClearLog) backend!
 *  - Hardware RDRAND + RDTSC RFC 4122 v4 / sequential UUID generator (ExUuidCreate)
 *  - Automatic per-PID handle reclamation on process exit/crash!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rpc_evtlog.hpp"

namespace micant::km::evtlog_baremetal {

class BareMetalEventLogEngine {
public:
    static constexpr size_t MAX_CHANNELS         = 4;
    static constexpr size_t MAX_RECORDS_PER_CHAN = 64;
    static constexpr size_t MAX_HANDLES          = 128;

private:
    struct EvtSpinLock {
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

    struct ChannelState {
        char     name[24]{};
        uint32_t nextRecordNumber{1u};
        uint32_t oldestRecordNumber{1u};
        uint32_t count{0u};
        uint32_t headIdx{0u}; // index of oldest stored record
        micant::abi::MicaEventLogRecord ring[MAX_RECORDS_PER_CHAN]{};
    };

    struct HandleEntry {
        bool     inUse{false};
        bool     isSource{false};
        uint32_t ownerPid{0u};
        uint32_t channelIdx{0u};
        uint32_t nextReadRecord{1u};
        uint32_t readInitialized{0u};
        uint64_t handleValue{0ULL};
        char     sourceName[32]{};
    };

    EvtSpinLock  m_lock{};
    bool         m_initialized{false};
    ChannelState m_channels[MAX_CHANNELS]{};
    HandleEntry  m_handles[MAX_HANDLES]{};
    uint64_t     m_uuidCounter{0x7200000000000001ULL};
    uint32_t     m_baseEpochSec{1797811200u}; // 2026-12-20 UTC baseline

    // Telemetry counters
    uint32_t m_handlesOpened{0u};
    uint32_t m_handlesActive{0u};
    uint32_t m_recordsWritten{0u};
    uint32_t m_recordsRead{0u};
    uint32_t m_channelsCleared{0u};
    uint32_t m_handlesAutoReclaimed{0u};
    uint32_t m_kernelErrorLogEntries{0u};
    uint32_t m_exUuidCreated{0u};
    uint32_t m_alpcRpcApCalls{0u};

    static char toLowerA(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    }

    static bool strEqI(const char* a, const char* b) noexcept {
        size_t i = 0u;
        while (a[i] && b[i]) {
            if (toLowerA(a[i]) != toLowerA(b[i])) return false;
            ++i;
        }
        return a[i] == '\0' && b[i] == '\0';
    }

    static void copyStr(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static uint64_t readEntropy64(uint64_t mix) noexcept {
        uint64_t val = 0ULL;
        uint8_t ok = 0u;
#if defined(__x86_64__)
        for (int tries = 0; tries < 8 && !ok; ++tries) {
            __asm__ __volatile__("rdrand %0; setc %1" : "=r"(val), "=qm"(ok) :: "cc");
        }
        uint32_t lo = 0u, hi = 0u;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        uint64_t tsc = (static_cast<uint64_t>(hi) << 32) | lo;
        val ^= tsc ^ (mix * 0x9E3779B97F4A7C15ULL);
#else
        val = mix * 0x9E3779B97F4A7C15ULL;
#endif
        // SplitMix64 avalanche
        val += 0x9E3779B97F4A7C15ULL;
        val = (val ^ (val >> 30)) * 0xBF58476D1CE4E5B9ULL;
        val = (val ^ (val >> 27)) * 0x94D049BB133111EBULL;
        return val ^ (val >> 31);
    }

    uint32_t currentEpochLocked() noexcept {
        uint32_t lo = 0u, hi = 0u;
#if defined(__x86_64__)
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
#endif
        uint64_t tsc = (static_cast<uint64_t>(hi) << 32) | lo;
        return m_baseEpochSec + static_cast<uint32_t>((tsc >> 30) & 0xFFFFu);
    }

    uint32_t resolveChannelIdxLocked(const char* name) const noexcept {
        if (!name || !name[0]) return 1u; // Default -> Application
        if (strEqI(name, "System"))      return 0u;
        if (strEqI(name, "Application")) return 1u;
        if (strEqI(name, "Security"))    return 2u;
        if (strEqI(name, "Setup"))       return 3u;
        return 1u; // Custom/unknown channel maps to Application
    }

    void appendRecordLocked(
        uint32_t chIdx,
        uint32_t eventId,
        uint16_t eventType,
        uint16_t category,
        uint16_t numStrings,
        uint32_t callerPid,
        uint32_t flags,
        const char* sourceName,
        const char* msg,
        const uint8_t* rawData,
        uint16_t rawLen
    ) noexcept {
        auto& ch = m_channels[chIdx % MAX_CHANNELS];
        size_t slot = 0u;
        if (ch.count < MAX_RECORDS_PER_CHAN) {
            slot = (ch.headIdx + ch.count) % MAX_RECORDS_PER_CHAN;
            ++ch.count;
        } else {
            slot = ch.headIdx;
            ch.headIdx = (ch.headIdx + 1u) % MAX_RECORDS_PER_CHAN;
            ++ch.oldestRecordNumber;
        }
        auto& rec = ch.ring[slot];
        rec = micant::abi::MicaEventLogRecord{};
        uint32_t nowSec    = currentEpochLocked();
        rec.recordNumber   = ch.nextRecordNumber++;
        rec.timeGenerated  = nowSec;
        rec.timeWritten    = nowSec;
        rec.eventId        = eventId;
        rec.eventType      = eventType;
        rec.eventCategory  = category;
        rec.numStrings     = (numStrings > 0u) ? numStrings : ((msg && msg[0]) ? 1u : 0u);
        rec.channelId      = chIdx % MAX_CHANNELS;
        rec.callerPid      = callerPid;
        rec.flags          = flags;
        copyStr(rec.sourceName, sizeof(rec.sourceName), (sourceName && sourceName[0]) ? sourceName : "MicaNT");
        copyStr(rec.computerName, sizeof(rec.computerName), "MICANT-HOST");
        copyStr(rec.channelName, sizeof(rec.channelName), ch.name);
        copyStr(rec.message, sizeof(rec.message), msg ? msg : "");
        uint16_t cLen = (rawLen > sizeof(rec.rawData)) ? static_cast<uint16_t>(sizeof(rec.rawData)) : rawLen;
        rec.rawDataLen = cLen;
        if (rawData && cLen > 0u) {
            for (uint16_t i = 0u; i < cLen; ++i) rec.rawData[i] = rawData[i];
        }
        ++m_recordsWritten;
    }

    void ensureSeededLocked() noexcept {
        if (m_initialized) return;
        m_initialized = true;
        copyStr(m_channels[0].name, sizeof(m_channels[0].name), "System");
        copyStr(m_channels[1].name, sizeof(m_channels[1].name), "Application");
        copyStr(m_channels[2].name, sizeof(m_channels[2].name), "Security");
        copyStr(m_channels[3].name, sizeof(m_channels[3].name), "Setup");
        using namespace micant::abi;
        appendRecordLocked(0u, 6005u, MICA_EVENTLOG_INFORMATION_TYPE, 0u, 1u, 4u, 0u, "EventLog",
                           "The Event log service was started.", nullptr, 0u);
        appendRecordLocked(0u, 12u, MICA_EVENTLOG_INFORMATION_TYPE, 1u, 1u, 4u, 0u, "MicaKernel",
                           "MicaNT 10.0 bare-metal executive initialized.", nullptr, 0u);
        appendRecordLocked(1u, 1000u, MICA_EVENTLOG_INFORMATION_TYPE, 0u, 1u, 4u, 0u, "MicaShell",
                           "Application event channel online.", nullptr, 0u);
        appendRecordLocked(2u, 4608u, MICA_EVENTLOG_AUDIT_SUCCESS, 12288u, 1u, 4u, 0u, "MicaSRM",
                           "MicaNT Security Reference Monitor is starting up.", nullptr, 0u);
        appendRecordLocked(3u, 1u, MICA_EVENTLOG_INFORMATION_TYPE, 0u, 1u, 4u, 0u, "MicaSetup",
                           "System32 sysroot verified.", nullptr, 0u);
    }

    HandleEntry* findHandleLocked(uint32_t callerPid, uint64_t h) noexcept {
        if ((h & 0xFF000000ULL) != micant::abi::MICA_EVTLOG_HANDLE_TAG) return nullptr;
        uint32_t slot = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        if (slot >= MAX_HANDLES) return nullptr;
        auto& ent = m_handles[slot];
        if (!ent.inUse || ent.handleValue != h) return nullptr;
        if (callerPid != 4u && ent.ownerPid != callerPid) return nullptr;
        return &ent;
    }

    void closeHandleSlotLocked(size_t idx) noexcept {
        if (idx >= MAX_HANDLES || !m_handles[idx].inUse) return;
        m_handles[idx] = HandleEntry{};
        if (m_handlesActive > 0u) --m_handlesActive;
    }

    const micant::abi::MicaEventLogRecord* findRecordByNumLocked(const ChannelState& ch, uint32_t recNum) const noexcept {
        if (ch.count == 0u || recNum < ch.oldestRecordNumber || recNum >= ch.nextRecordNumber) return nullptr;
        uint32_t delta = recNum - ch.oldestRecordNumber;
        if (delta >= ch.count) return nullptr;
        size_t idx = (ch.headIdx + delta) % MAX_RECORDS_PER_CHAN;
        return &ch.ring[idx];
    }

public:
    static BareMetalEventLogEngine& get() noexcept {
        static BareMetalEventLogEngine instance;
        return instance;
    }

    static bool isEventLogHandle(uint64_t h) noexcept {
        return (h & 0xFF000000ULL) == micant::abi::MICA_EVTLOG_HANDLE_TAG;
    }

    void initialize() noexcept {
        uint64_t fl = m_lock.lockIrqSave();
        ensureSeededLocked();
        m_lock.unlockIrqRestore(fl);
    }

    void noteAlpcRpcApCall() noexcept {
        __atomic_add_fetch(&m_alpcRpcApCalls, 1u, __ATOMIC_RELAXED);
    }

    // Hardware-entropy RFC 4122 v4 / sequential UUID generator (used by ExUuidCreate & rpcrt4.dll!)
    void generateUuid(micant::abi::MicaDdkGuid& out, bool sequential = false) noexcept {
        uint64_t fl = m_lock.lockIrqSave();
        uint64_t seq = m_uuidCounter++;
        ++m_exUuidCreated;
        m_lock.unlockIrqRestore(fl);

        uint64_t r0 = readEntropy64(seq);
        uint64_t r1 = readEntropy64(seq ^ 0xA5A55A5AF0F00F0FULL);
        if (sequential) {
            out.data1 = static_cast<uint32_t>(seq & 0xFFFFFFFFULL);
            out.data2 = static_cast<uint16_t>((seq >> 32) & 0xFFFFu);
            out.data3 = static_cast<uint16_t>((0x1000u) | ((seq >> 48) & 0x0FFFu)); // Version 1 sequential
        } else {
            out.data1 = static_cast<uint32_t>(r0 & 0xFFFFFFFFULL);
            out.data2 = static_cast<uint16_t>((r0 >> 32) & 0xFFFFu);
            out.data3 = static_cast<uint16_t>(0x4000u | ((r0 >> 48) & 0x0FFFu)); // RFC 4122 Version 4
        }
        for (size_t i = 0u; i < 8u; ++i) {
            out.data4[i] = static_cast<uint8_t>((r1 >> (i * 8u)) & 0xFFu);
        }
        out.data4[0] = static_cast<uint8_t>((out.data4[0] & 0x3Fu) | 0x80u); // RFC 4122 Variant 1 (10xxxxxx)
    }

    // Ring-0 Driver WDK Sink: IoWriteErrorLogEntry -> System Event Log Channel!
    void writeKernelErrorLogEntry(
        const char* driverName,
        const micant::abi::MicaIoErrorLogPacket& pkt
    ) noexcept {
        uint64_t fl = m_lock.lockIrqSave();
        ensureSeededLocked();
        char msg[168]{};
        copyStr(msg, sizeof(msg), "Kernel driver error log entry reported via IoWriteErrorLogEntry.");
        uint16_t dLen = (pkt.dumpDataSize > 24u) ? 24u : pkt.dumpDataSize;
        appendRecordLocked(
            0u, // System channel
            pkt.errorCode,
            micant::abi::MICA_EVENTLOG_ERROR_TYPE,
            pkt.eventCategory,
            1u,
            4u,
            1u, // kernelDriverErrorLog flag
            (driverName && driverName[0]) ? driverName : "MicaDriver",
            msg,
            reinterpret_cast<const uint8_t*>(pkt.dumpData),
            dLen
        );
        ++m_kernelErrorLogEntries;
        m_lock.unlockIrqRestore(fl);
    }

    // Unified SMAP-Hardened Syscall Entry (SSN 0x101 NtEventLogOpMica)
    uint32_t executeOp(
        uint32_t callerPid,
        micant::abi::MicaEventLogOpReq& req,
        micant::abi::MicaEventLogRecord* kRecordBuf,
        uint32_t kRecordCap,
        micant::abi::MicaDdkGuid* kOutGuid,
        char (*kChannelNames)[48],
        uint32_t kChannelCap
    ) noexcept {
        using namespace micant::abi;
        req.outWin32Error = 0u;

        if (req.op == MICA_EVTLOG_OP_UUID_CREATE) {
            if (!kOutGuid) { req.outWin32Error = 87u; return 0xC000000Du; }
            generateUuid(*kOutGuid, req.param0 != 0u);
            req.outCount = 1u;
            return 0u;
        }

        uint64_t fl = m_lock.lockIrqSave();
        ensureSeededLocked();

        if (req.op == MICA_EVTLOG_OP_OPEN_LOG || req.op == MICA_EVTLOG_OP_REGISTER_SOURCE) {
            bool isSrc = (req.op == MICA_EVTLOG_OP_REGISTER_SOURCE);
            uint32_t chIdx = resolveChannelIdxLocked(req.channelName);
            if (isSrc && req.channelName[0] == '\0') {
                chIdx = 1u; // Default Win32 RegisterEventSource writes to Application channel
            }
            size_t freeIdx = MAX_HANDLES;
            for (size_t i = 0u; i < MAX_HANDLES; ++i) {
                if (!m_handles[i].inUse) { freeIdx = i; break; }
            }
            if (freeIdx == MAX_HANDLES) {
                req.outWin32Error = 8u; // ERROR_NOT_ENOUGH_MEMORY
                m_lock.unlockIrqRestore(fl);
                return 0xC000009Au;
            }
            auto& ent = m_handles[freeIdx];
            ent = HandleEntry{};
            ent.inUse           = true;
            ent.isSource        = isSrc;
            ent.ownerPid        = callerPid;
            ent.channelIdx      = chIdx;
            ent.nextReadRecord  = m_channels[chIdx].oldestRecordNumber;
            ent.readInitialized = 0u;
            ent.handleValue     = MICA_EVTLOG_HANDLE_TAG | static_cast<uint64_t>(freeIdx);
            copyStr(ent.sourceName, sizeof(ent.sourceName),
                    req.sourceName[0] ? req.sourceName : (req.channelName[0] ? req.channelName : "MicaApp"));
            ++m_handlesOpened;
            ++m_handlesActive;
            req.outHandle = ent.handleValue;
            req.outCount  = m_channels[chIdx].count;
            req.outOldest = m_channels[chIdx].oldestRecordNumber;
            m_lock.unlockIrqRestore(fl);
            return 0u;
        }

        if (req.op == MICA_EVTLOG_OP_CLOSE_HANDLE) {
            auto* ent = findHandleLocked(callerPid, req.handle);
            if (!ent) {
                req.outWin32Error = 6u; // ERROR_INVALID_HANDLE
                m_lock.unlockIrqRestore(fl);
                return 0xC0000008u;
            }
            size_t slot = static_cast<size_t>(req.handle & 0x00FFFFFFULL);
            closeHandleSlotLocked(slot);
            m_lock.unlockIrqRestore(fl);
            return 0u;
        }

        if (req.op == MICA_EVTLOG_OP_REPORT_EVENT) {
            auto* ent = findHandleLocked(callerPid, req.handle);
            if (!ent || !kRecordBuf || kRecordCap == 0u) {
                req.outWin32Error = ent ? 87u : 6u;
                m_lock.unlockIrqRestore(fl);
                return ent ? 0xC000000Du : 0xC0000008u;
            }
            const auto& inRec = kRecordBuf[0];
            const char* srcNm = inRec.sourceName[0] ? inRec.sourceName : ent->sourceName;
            appendRecordLocked(
                ent->channelIdx,
                inRec.eventId,
                inRec.eventType,
                inRec.eventCategory,
                inRec.numStrings,
                callerPid,
                0u,
                srcNm,
                inRec.message,
                inRec.rawData,
                inRec.rawDataLen
            );
            req.outCount  = m_channels[ent->channelIdx].nextRecordNumber - 1u;
            req.outOldest = m_channels[ent->channelIdx].oldestRecordNumber;
            m_lock.unlockIrqRestore(fl);
            return 0u;
        }

        if (req.op == MICA_EVTLOG_OP_READ_EVENT) {
            auto* ent = findHandleLocked(callerPid, req.handle);
            if (!ent) {
                req.outWin32Error = 6u;
                m_lock.unlockIrqRestore(fl);
                return 0xC0000008u;
            }
            const auto& ch = m_channels[ent->channelIdx];
            uint32_t readFlags = req.param0;
            uint32_t seekRec   = req.param1;
            bool isSeek        = (readFlags & MICA_EVENTLOG_SEEK_READ) != 0u;
            // Allow 0-count SEEK_READ as an atomic cursor rewind (used on ERROR_INSUFFICIENT_BUFFER)
            if (isSeek && req.param2 == 0u) {
                ent->nextReadRecord  = seekRec;
                ent->readInitialized = 1u;
                req.outCount         = 0u;
                req.outOldest        = ch.oldestRecordNumber;
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }
            if (!kRecordBuf || kRecordCap == 0u) {
                req.outWin32Error = 87u;
                m_lock.unlockIrqRestore(fl);
                return 0xC000000Du;
            }
            uint32_t maxWant   = (req.param2 > 0u && req.param2 < kRecordCap) ? req.param2 : kRecordCap;
            bool backwards     = (readFlags & MICA_EVENTLOG_BACKWARDS_READ) != 0u;

            if (ch.count == 0u) {
                req.outCount      = 0u;
                req.outWin32Error = 38u; // ERROR_HANDLE_EOF
                m_lock.unlockIrqRestore(fl);
                return 0u;
            }

            uint32_t newest = ch.nextRecordNumber - 1u;
            uint32_t cursor = 0u;
            if (isSeek) {
                cursor = seekRec;
                ent->readInitialized = 1u;
            } else if (ent->readInitialized == 0u) {
                cursor = backwards ? newest : ch.oldestRecordNumber;
                ent->readInitialized = 1u;
            } else {
                cursor = ent->nextReadRecord;
            }

            uint32_t copied = 0u;
            while (copied < maxWant) {
                const auto* rec = findRecordByNumLocked(ch, cursor);
                if (!rec) break;
                kRecordBuf[copied++] = *rec;
                ++m_recordsRead;
                if (backwards) {
                    if (cursor <= ch.oldestRecordNumber) { cursor = 0u; break; }
                    --cursor;
                } else {
                    ++cursor;
                    if (cursor >= ch.nextRecordNumber) break;
                }
            }
            ent->nextReadRecord = cursor;
            req.outCount  = copied;
            req.outOldest = ch.oldestRecordNumber;
            if (copied == 0u) {
                req.outWin32Error = 38u; // ERROR_HANDLE_EOF
            }
            m_lock.unlockIrqRestore(fl);
            return 0u;
        }

        if (req.op == MICA_EVTLOG_OP_QUERY_INFO) {
            uint32_t chIdx = 0u;
            if (req.handle != 0ULL) {
                auto* ent = findHandleLocked(callerPid, req.handle);
                if (!ent) {
                    req.outWin32Error = 6u;
                    m_lock.unlockIrqRestore(fl);
                    return 0xC0000008u;
                }
                chIdx = ent->channelIdx;
            } else {
                chIdx = resolveChannelIdxLocked(req.channelName);
            }
            const auto& ch = m_channels[chIdx];
            req.outCount  = ch.count;
            req.outOldest = ch.oldestRecordNumber;
            req.outFlags  = (ch.count >= MAX_RECORDS_PER_CHAN) ? 1u : 0u;
            m_lock.unlockIrqRestore(fl);
            return 0u;
        }

        if (req.op == MICA_EVTLOG_OP_CLEAR_LOG) {
            uint32_t chIdx = 0u;
            if (req.handle != 0ULL) {
                auto* ent = findHandleLocked(callerPid, req.handle);
                if (!ent) {
                    req.outWin32Error = 6u;
                    m_lock.unlockIrqRestore(fl);
                    return 0xC0000008u;
                }
                chIdx = ent->channelIdx;
            } else {
                chIdx = resolveChannelIdxLocked(req.channelName);
            }
            auto& ch = m_channels[chIdx];
            ch.count              = 0u;
            ch.headIdx            = 0u;
            ch.oldestRecordNumber = ch.nextRecordNumber;
            ++m_channelsCleared;
            req.outCount  = 0u;
            req.outOldest = ch.oldestRecordNumber;
            m_lock.unlockIrqRestore(fl);
            return 0u;
        }

        if (req.op == MICA_EVTLOG_OP_ENUM_CHANNELS) {
            req.outCount = static_cast<uint32_t>(MAX_CHANNELS);
            if (kChannelNames && kChannelCap > 0u) {
                uint32_t n = (kChannelCap < MAX_CHANNELS) ? kChannelCap : static_cast<uint32_t>(MAX_CHANNELS);
                for (uint32_t i = 0u; i < n; ++i) {
                    copyStr(kChannelNames[i], 48u, m_channels[i].name);
                }
            }
            m_lock.unlockIrqRestore(fl);
            return 0u;
        }

        req.outWin32Error = 87u;
        m_lock.unlockIrqRestore(fl);
        return 0xC000000Du;
    }

    uint32_t closeHandleDirect(uint32_t callerPid, uint64_t h) noexcept {
        uint64_t fl = m_lock.lockIrqSave();
        auto* ent = findHandleLocked(callerPid, h);
        if (!ent) {
            m_lock.unlockIrqRestore(fl);
            return 0xC0000008u;
        }
        closeHandleSlotLocked(static_cast<size_t>(h & 0x00FFFFFFULL));
        m_lock.unlockIrqRestore(fl);
        return 0u;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid <= 4u) return;
        uint64_t fl = m_lock.lockIrqSave();
        for (size_t i = 0u; i < MAX_HANDLES; ++i) {
            if (m_handles[i].inUse && m_handles[i].ownerPid == pid) {
                closeHandleSlotLocked(i);
                ++m_handlesAutoReclaimed;
            }
        }
        m_lock.unlockIrqRestore(fl);
    }

    void fillTelemetry(uint32_t wdkRpcEvtCalls, uint32_t wdkExportCount, micant::abi::MicaRpcEvt72Telemetry& out) noexcept {
        uint64_t fl = m_lock.lockIrqSave();
        ensureSeededLocked();
        out = micant::abi::MicaRpcEvt72Telemetry{};
        out.magic                   = micant::abi::MICA_RPC_EVT72_MAGIC;
        out.evtHandlesOpened        = m_handlesOpened;
        out.evtHandlesActive        = m_handlesActive;
        out.evtRecordsWritten       = m_recordsWritten;
        out.evtRecordsRead          = m_recordsRead;
        out.evtChannelsCleared      = m_channelsCleared;
        out.evtHandlesAutoReclaimed = m_handlesAutoReclaimed;
        out.kernelErrorLogEntries   = m_kernelErrorLogEntries;
        out.exUuidCreated           = m_exUuidCreated;
        out.alpcRpcApCalls          = __atomic_load_n(&m_alpcRpcApCalls, __ATOMIC_RELAXED);
        out.wdkRpcEvtCalls          = wdkRpcEvtCalls;
        out.wdkExportCount          = wdkExportCount;
        m_lock.unlockIrqRestore(fl);
    }
};

} // namespace micant::km::evtlog_baremetal
