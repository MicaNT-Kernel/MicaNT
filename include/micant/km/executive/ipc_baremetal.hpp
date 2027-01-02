// ============================================================================
// MicaNT: Freestanding Bare-Metal NT IPC Executive
//         (NPFS Named & Anonymous Pipes + ALPC Local Procedure Call Ports)
// (include/micant/km/executive/ipc_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 IPC subsystem implementing
//   authentic Dave Cutler Windows NT inter-process communication:
//     1. NPFS (Named Pipe File System):
//        - Anonymous pipes (`CreatePipe`) & Named pipes (`\Device\NamedPipe\...`)
//        - Full-duplex channels (Server->Client & Client->Server independent 4 KiB
//          ring buffers) supporting BOTH Byte-Stream and Message-Framed modes
//        - Per-process isolated handle tables with OBJ_INHERIT inheritance across
//          NtCreateUserProcess (enabling STARTF_USESTDHANDLES child stdio capture!)
//        - Authentic ConnectNamedPipe, DisconnectNamedPipe, PeekNamedPipe,
//          WaitNamedPipeW, TransactNamedPipe, and ERROR_BROKEN_PIPE EOF semantics
//     2. ALPC (Advanced Local Procedure Call):
//        - Named `\RPC Control\<name>` connection ports (`NtAlpcCreatePort`)
//        - Client/server handshake (`NtAlpcConnectPort` <-> `NtAlpcAcceptConnectPort`)
//        - Atomic single-syscall Request/Reply RPC (`NtAlpcSendWaitReceivePort`)
//          with kernel-stamped unforgeable ClientId (PID/TID) & MessageId!
//     3. Zero-leak reclamation on CloseHandle, normal exit, AND crash exit!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/ob_hotpath140.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::ipc_baremetal {

// ============================================================================
// 1. NPFS Named & Anonymous Pipe Engine
// ============================================================================

class BareMetalPipeManager {
public:
    static constexpr size_t MAX_PIPES        = 16;
    static constexpr size_t PIPE_BUF_CAP     = 4096;
    static constexpr size_t MAX_MSG_FRAMES   = 32;
    static constexpr size_t MAX_PROC_TABLES  = 64;
    static constexpr size_t HANDLES_PER_PROC = 24;

    struct PendingConnectCompletion {
        bool     valid{false};
        uint32_t ownerPid{0};
        uint64_t ownerCr3{0};
        uint64_t pipeHandle{0};
        uint64_t overlappedVa{0};
        uint64_t hEvent{0};
    };

private:
    enum class PipeState : uint8_t {
        Free         = 0,
        Listening    = 1, // Server created named pipe, awaiting client CreateFileW
        Connected    = 2, // Active full-duplex or anonymous pipe
        Disconnected = 3  // One side closed or DisconnectNamedPipe called
    };

    struct PipeStreamBuf {
        uint8_t  data[PIPE_BUF_CAP]{};
        uint32_t head{0};
        uint32_t tail{0};
        uint32_t count{0};
        // Message-mode frame length queue (when PIPE_TYPE_MESSAGE is enabled)
        uint32_t msgLens[MAX_MSG_FRAMES]{};
        uint32_t msgHead{0};
        uint32_t msgTail{0};
        uint32_t msgCount{0};

        void clear() noexcept {
            head = tail = count = 0;
            msgHead = msgTail = msgCount = 0;
        }

        size_t freeSpace() const noexcept { return PIPE_BUF_CAP - count; }

        void pushBytes(const uint8_t* src, size_t n) noexcept {
            for (size_t i = 0; i < n; ++i) {
                data[tail] = src[i];
                tail = (tail + 1u) % PIPE_BUF_CAP;
            }
            count += static_cast<uint32_t>(n);
        }

        void popBytes(uint8_t* dst, size_t n) noexcept {
            for (size_t i = 0; i < n; ++i) {
                if (dst) dst[i] = data[head];
                head = (head + 1u) % PIPE_BUF_CAP;
            }
            count -= static_cast<uint32_t>(n);
        }

        void peekBytes(uint8_t* dst, size_t n) const noexcept {
            uint32_t p = head;
            for (size_t i = 0; i < n; ++i) {
                if (dst) dst[i] = data[p];
                p = (p + 1u) % PIPE_BUF_CAP;
            }
        }
    };

    struct PipeObject {
        bool          inUse{false};
        bool          isAnonymous{false};
        bool          messageMode{false};
        PipeState     state{PipeState::Free};
        char          name[64]{};
        uint32_t      openMode{0};
        uint32_t      serverRefCount{0}; // For anonymous: read-end refcount; for named: server-end refcount
        uint32_t      clientRefCount{0}; // For anonymous: write-end refcount; for named: client-end refcount
        uint32_t      disconnectGen{0};  // Incremented on DisconnectNamedPipe to invalidate stale client handles
        PendingConnectCompletion pendingConnect{};
        PipeStreamBuf s2c{};             // Server -> Client (unused for anonymous)
        PipeStreamBuf c2s{};             // Client -> Server (primary stream for anonymous: writer -> reader)
    };

    struct PipeHandleEntry {
        bool     inUse{false};
        bool     isServerSide{false}; // Named: true=server, false=client; Anon: true=read-end, false=write-end
        uint32_t pipeIdx{0};
        uint32_t attributes{0};       // MICA_OBJ_INHERIT | MICA_OBJ_PROTECT_FROM_CLOSE
        uint32_t disconnectGen{0};    // Generation snapshot when handle was created
    };

    struct ProcPipeTable {
        bool            inUse{false};
        uint32_t        ownerPid{0};
        PipeHandleEntry entries[HANDLES_PER_PROC]{};
    };

    PipeObject        m_pipes[MAX_PIPES]{};
    ProcPipeTable     m_tables[MAX_PROC_TABLES]{};
    volatile uint32_t m_lock{0};

    uint32_t m_activePipes{0};
    uint32_t m_activeHandles{0};
    uint64_t m_totalCreated{0};
    uint64_t m_totalDestroyed{0};
    uint64_t m_totalBytes{0};
    uint64_t m_totalMessages{0};
    uint64_t m_totalBroken{0};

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

    static char toLower(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    }

    static bool equalICase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLower(*a++) != toLower(*b++)) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static bool startsWithICase(const char* s, const char* pfx) noexcept {
        if (!s || !pfx) return false;
        while (*pfx) {
            if (*s == '\0' || toLower(*s++) != toLower(*pfx++)) return false;
        }
        return true;
    }

    static void normalizePipeName(char* dst, size_t cap, const char* raw) noexcept {
        if (!dst || cap == 0) return;
        dst[0] = '\0';
        if (!raw || raw[0] == '\0') return;
        const char* p = raw;
        if (startsWithICase(p, "\\\\.\\pipe\\")) p += 9;
        else if (startsWithICase(p, "\\??\\pipe\\")) p += 9;
        else if (startsWithICase(p, "\\Device\\NamedPipe\\")) p += 18;
        size_t i = 0;
        while (p[i] && i + 1 < cap) { dst[i] = p[i]; ++i; }
        dst[i] = '\0';
    }

    static uint64_t encodeHandle(size_t slot) noexcept {
        return micant::abi::MICA_PIPE_HANDLE_TAG | static_cast<uint64_t>((slot + 1) * 4);
    }

    static int decodeSlot(uint64_t h) noexcept {
        if ((h & 0xFF000000ULL) != micant::abi::MICA_PIPE_HANDLE_TAG) return -1;
        uint64_t low = h & 0x00FFFFFFULL;
        if (low < 4 || (low & 3ULL) != 0) return -1;
        size_t s = static_cast<size_t>((low / 4) - 1);
        return (s < HANDLES_PER_PROC) ? static_cast<int>(s) : -1;
    }

    int findTableLocked(uint32_t pid) const noexcept {
        for (size_t i = 0; i < MAX_PROC_TABLES; ++i) {
            if (m_tables[i].inUse && m_tables[i].ownerPid == pid) return static_cast<int>(i);
        }
        return -1;
    }

    int getOrCreateTableLocked(uint32_t pid) noexcept {
        int idx = findTableLocked(pid);
        if (idx >= 0) return idx;
        if (pid == 0) return -1;
        for (size_t i = 0; i < MAX_PROC_TABLES; ++i) {
            if (!m_tables[i].inUse) {
                m_tables[i] = ProcPipeTable{};
                m_tables[i].inUse = true;
                m_tables[i].ownerPid = pid;
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    uint64_t allocHandleLocked(int tblIdx, uint32_t pipeIdx, bool serverSide, uint32_t attrs, int prefSlot = -1) noexcept {
        auto& tbl = m_tables[tblIdx];
        int chosen = -1;
        if (prefSlot >= 0 && static_cast<size_t>(prefSlot) < HANDLES_PER_PROC && !tbl.entries[prefSlot].inUse) {
            chosen = prefSlot;
        } else {
            for (size_t s = 0; s < HANDLES_PER_PROC; ++s) {
                if (!tbl.entries[s].inUse) { chosen = static_cast<int>(s); break; }
            }
        }
        if (chosen < 0) return 0;
        auto& e = tbl.entries[chosen];
        e.inUse         = true;
        e.isServerSide  = serverSide;
        e.pipeIdx       = pipeIdx;
        e.attributes    = attrs & (micant::abi::MICA_OBJ_INHERIT | micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE);
        e.disconnectGen = m_pipes[pipeIdx].disconnectGen;
        if (serverSide) m_pipes[pipeIdx].serverRefCount++;
        else            m_pipes[pipeIdx].clientRefCount++;
        m_activeHandles++;
        return encodeHandle(static_cast<size_t>(chosen));
    }

    PipeHandleEntry* resolveLocked(uint32_t pid, uint64_t h) noexcept {
        int slot = decodeSlot(h);
        if (slot < 0) return nullptr;
        int tblIdx = findTableLocked(pid);
        if (tblIdx < 0) return nullptr;
        auto& e = m_tables[tblIdx].entries[slot];
        if (!e.inUse || e.pipeIdx >= MAX_PIPES || !m_pipes[e.pipeIdx].inUse) return nullptr;
        return &e;
    }

    void maybeDestroyPipeLocked(uint32_t pipeIdx) noexcept {
        if (pipeIdx >= MAX_PIPES) return;
        auto& p = m_pipes[pipeIdx];
        if (!p.inUse) return;
        if (p.serverRefCount == 0 && p.clientRefCount == 0) {
            p = PipeObject{};
            if (m_activePipes > 0) m_activePipes--;
            m_totalDestroyed++;
        } else if (p.state == PipeState::Connected &&
                   ((p.isAnonymous && (p.serverRefCount == 0 || p.clientRefCount == 0)) ||
                    (!p.isAnonymous && (p.serverRefCount == 0 || p.clientRefCount == 0)))) {
            p.state = PipeState::Disconnected;
        }
    }

public:
    static BareMetalPipeManager& get() noexcept {
        static BareMetalPipeManager instance;
        return instance;
    }

    [[nodiscard]] static bool isPipeHandle(uint64_t h) noexcept {
        return (h & 0xFF000000ULL) == micant::abi::MICA_PIPE_HANDLE_TAG;
    }

    [[nodiscard]] static bool isNamedPipePath(const char* path) noexcept {
        return startsWithICase(path, "\\\\.\\pipe\\") ||
               startsWithICase(path, "\\??\\pipe\\") ||
               startsWithICase(path, "\\Device\\NamedPipe\\");
    }

    uint32_t createPipe(
        uint32_t callerPid,
        const char* rawName,
        uint32_t openMode,
        uint32_t pipeMode,
        uint32_t handleAttrs,
        uint64_t& outReadOrServerH,
        uint64_t& outWriteH
    ) noexcept {
        outReadOrServerH = 0;
        outWriteH = 0;
        char norm[64]{};
        normalizePipeName(norm, sizeof(norm), rawName);
        bool isAnon = (norm[0] == '\0');

        uint64_t flags = lockIrqSave();
        int tblIdx = getOrCreateTableLocked(callerPid);
        if (tblIdx < 0) { unlockIrqRestore(flags); return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES; }

        int pipeIdx = -1;
        for (size_t i = 0; i < MAX_PIPES; ++i) {
            if (!m_pipes[i].inUse) { pipeIdx = static_cast<int>(i); break; }
        }
        if (pipeIdx < 0) { unlockIrqRestore(flags); return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES; }

        auto& p = m_pipes[pipeIdx];
        p = PipeObject{};
        p.inUse       = true;
        p.isAnonymous = isAnon;
        p.messageMode = !isAnon && ((pipeMode & micant::abi::MICA_PIPE_TYPE_MESSAGE) != 0);
        p.state       = isAnon ? PipeState::Connected : PipeState::Listening;
        p.openMode    = openMode ? openMode : micant::abi::MICA_PIPE_ACCESS_DUPLEX;
        std::memcpy(p.name, norm, sizeof(p.name));
        m_activePipes++;
        m_totalCreated++;

        if (isAnon) {
            // Anonymous pipe: serverSide=true is Read end, serverSide=false is Write end
            uint64_t hRead  = allocHandleLocked(tblIdx, static_cast<uint32_t>(pipeIdx), true,  handleAttrs);
            uint64_t hWrite = allocHandleLocked(tblIdx, static_cast<uint32_t>(pipeIdx), false, handleAttrs);
            if (hRead == 0 || hWrite == 0) {
                if (hRead) {
                    int s = decodeSlot(hRead);
                    if (s >= 0) { m_tables[tblIdx].entries[s] = PipeHandleEntry{}; m_activeHandles--; p.serverRefCount--; }
                }
                if (hWrite) {
                    int s = decodeSlot(hWrite);
                    if (s >= 0) { m_tables[tblIdx].entries[s] = PipeHandleEntry{}; m_activeHandles--; p.clientRefCount--; }
                }
                maybeDestroyPipeLocked(static_cast<uint32_t>(pipeIdx));
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            }
            outReadOrServerH = hRead;
            outWriteH        = hWrite;
        } else {
            uint64_t hSrv = allocHandleLocked(tblIdx, static_cast<uint32_t>(pipeIdx), true, handleAttrs);
            if (hSrv == 0) {
                maybeDestroyPipeLocked(static_cast<uint32_t>(pipeIdx));
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            }
            outReadOrServerH = hSrv;
        }

        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t openNamedPipeClient(
        uint32_t callerPid,
        const char* rawPath,
        uint64_t& outClientH,
        PendingConnectCompletion* outPendingConn = nullptr
    ) noexcept {
        outClientH = 0;
        if (outPendingConn) *outPendingConn = PendingConnectCompletion{};
        char norm[64]{};
        normalizePipeName(norm, sizeof(norm), rawPath);
        if (norm[0] == '\0') return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;

        uint64_t flags = lockIrqSave();
        int foundAny = -1;
        int listeningIdx = -1;
        for (size_t i = 0; i < MAX_PIPES; ++i) {
            if (m_pipes[i].inUse && !m_pipes[i].isAnonymous && equalICase(m_pipes[i].name, norm)) {
                foundAny = static_cast<int>(i);
                if (m_pipes[i].state == PipeState::Listening) {
                    listeningIdx = static_cast<int>(i);
                    break;
                }
            }
        }
        if (foundAny < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (listeningIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_PIPE_BUSY;
        }

        int tblIdx = getOrCreateTableLocked(callerPid);
        if (tblIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        uint64_t h = allocHandleLocked(tblIdx, static_cast<uint32_t>(listeningIdx), false, 0);
        if (h == 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        m_pipes[listeningIdx].state = PipeState::Connected;
        if (m_pipes[listeningIdx].pendingConnect.valid) {
            if (outPendingConn) *outPendingConn = m_pipes[listeningIdx].pendingConnect;
            m_pipes[listeningIdx].pendingConnect = PendingConnectCompletion{};
        }
        unlockIrqRestore(flags);
        outClientH = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t startOverlappedConnect(
        uint32_t callerPid,
        uint64_t callerCr3,
        uint64_t handle,
        uint64_t overlappedVa,
        uint64_t hEvent
    ) noexcept {
        uint64_t flags = lockIrqSave();
        auto* e = resolveLocked(callerPid, handle);
        if (!e) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        auto& p = m_pipes[e->pipeIdx];
        if (p.isAnonymous || !e->isServerSide) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        if (p.state == PipeState::Connected) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_PIPE_CONNECTED;
        }
        if (p.state == PipeState::Disconnected) {
            p.s2c.clear();
            p.c2s.clear();
            p.state = PipeState::Listening;
        }
        p.pendingConnect.valid        = true;
        p.pendingConnect.ownerPid     = callerPid;
        p.pendingConnect.ownerCr3     = callerCr3;
        p.pendingConnect.pipeHandle   = handle;
        p.pendingConnect.overlappedVa = overlappedVa;
        p.pendingConnect.hEvent       = hEvent;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_PENDING;
    }

    /**
     * @brief Blocking/non-blocking Pipe Read. Returns bytes read (>= 0) OR negative NTSTATUS
     *        OR MICA_IPC_WOULD_BLOCK when empty & peer writer is still alive.
     */
    uint64_t readPipe(
        uint32_t callerPid,
        uint64_t handle,
        uint8_t* dstBuf,
        uint32_t maxBytes,
        uint32_t& outStatus
    ) noexcept {
        outStatus = micant::abi::MICA_STATUS_SUCCESS;
        uint64_t flags = lockIrqSave();
        auto* e = resolveLocked(callerPid, handle);
        if (!e) {
            unlockIrqRestore(flags);
            outStatus = micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        auto& p = m_pipes[e->pipeIdx];
        if (p.isAnonymous && !e->isServerSide) {
            // Cannot read from write-only end of an anonymous pipe!
            unlockIrqRestore(flags);
            outStatus = micant::abi::MICA_STATUS_ACCESS_DENIED;
            return 0;
        }
        if (!e->isServerSide && e->disconnectGen != p.disconnectGen) {
            m_totalBroken++;
            unlockIrqRestore(flags);
            outStatus = micant::abi::MICA_STATUS_PIPE_BROKEN;
            return 0;
        }
        PipeStreamBuf& stream = e->isServerSide ? p.c2s : p.s2c;
        uint32_t peerRefs     = e->isServerSide ? p.clientRefCount : p.serverRefCount;

        if (stream.count == 0) {
            if (peerRefs == 0 || p.state == PipeState::Disconnected) {
                m_totalBroken++;
                unlockIrqRestore(flags);
                outStatus = micant::abi::MICA_STATUS_PIPE_BROKEN;
                return 0;
            }
            unlockIrqRestore(flags);
            return micant::abi::MICA_IPC_WOULD_BLOCK;
        }

        uint32_t toRead = 0;
        if (p.messageMode && stream.msgCount > 0) {
            uint32_t frameLen = stream.msgLens[stream.msgHead];
            if (maxBytes >= frameLen) {
                toRead = frameLen;
                stream.msgHead = (stream.msgHead + 1u) % MAX_MSG_FRAMES;
                stream.msgCount--;
            } else {
                toRead = maxBytes;
                stream.msgLens[stream.msgHead] = frameLen - maxBytes;
                outStatus = micant::abi::MICA_STATUS_MORE_DATA;
            }
        } else {
            toRead = (stream.count < maxBytes) ? stream.count : maxBytes;
        }
        stream.popBytes(dstBuf, toRead);
        unlockIrqRestore(flags);
        return toRead;
    }

    uint64_t writePipe(
        uint32_t callerPid,
        uint64_t handle,
        const uint8_t* srcBuf,
        uint32_t numBytes,
        uint32_t& outStatus
    ) noexcept {
        outStatus = micant::abi::MICA_STATUS_SUCCESS;
        uint64_t flags = lockIrqSave();
        auto* e = resolveLocked(callerPid, handle);
        if (!e) {
            unlockIrqRestore(flags);
            outStatus = micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        auto& p = m_pipes[e->pipeIdx];
        if (p.isAnonymous && e->isServerSide) {
            // Cannot write to read-only end of an anonymous pipe!
            unlockIrqRestore(flags);
            outStatus = micant::abi::MICA_STATUS_ACCESS_DENIED;
            return 0;
        }
        if (!e->isServerSide && e->disconnectGen != p.disconnectGen) {
            m_totalBroken++;
            unlockIrqRestore(flags);
            outStatus = micant::abi::MICA_STATUS_PIPE_BROKEN;
            return 0;
        }
        PipeStreamBuf& stream = e->isServerSide ? p.s2c : p.c2s;
        uint32_t peerRefs     = e->isServerSide ? p.clientRefCount : p.serverRefCount;

        if (peerRefs == 0 || p.state == PipeState::Disconnected) {
            m_totalBroken++;
            unlockIrqRestore(flags);
            outStatus = micant::abi::MICA_STATUS_PIPE_BROKEN;
            return 0;
        }
        if (p.state == PipeState::Listening) {
            unlockIrqRestore(flags);
            outStatus = micant::abi::MICA_STATUS_PIPE_LISTENING;
            return 0;
        }
        if (numBytes == 0) {
            unlockIrqRestore(flags);
            return 0;
        }
        if (stream.freeSpace() < numBytes || (p.messageMode && stream.msgCount >= MAX_MSG_FRAMES)) {
            if (numBytes > PIPE_BUF_CAP) {
                unlockIrqRestore(flags);
                outStatus = micant::abi::MICA_STATUS_BUFFER_TOO_SMALL;
                return 0;
            }
            unlockIrqRestore(flags);
            return micant::abi::MICA_IPC_WOULD_BLOCK;
        }

        stream.pushBytes(srcBuf, numBytes);
        if (p.messageMode) {
            stream.msgLens[stream.msgTail] = numBytes;
            stream.msgTail = (stream.msgTail + 1u) % MAX_MSG_FRAMES;
            stream.msgCount++;
            m_totalMessages++;
        }
        m_totalBytes += numBytes;
        unlockIrqRestore(flags);
        return numBytes;
    }

    uint64_t fsControlPipe(uint32_t callerPid, micant::abi::MicaPipeFsctlReq& req, uint8_t* peekDst) noexcept {
        uint64_t flags = lockIrqSave();
        if (req.fsctlCode == micant::abi::MICA_FSCTL_PIPE_WAIT) {
            char norm[64]{};
            normalizePipeName(norm, sizeof(norm), req.pipeName);
            bool exists = false, listening = false;
            for (size_t i = 0; i < MAX_PIPES; ++i) {
                if (m_pipes[i].inUse && !m_pipes[i].isAnonymous && equalICase(m_pipes[i].name, norm)) {
                    exists = true;
                    if (m_pipes[i].state == PipeState::Listening) { listening = true; break; }
                }
            }
            unlockIrqRestore(flags);
            if (!exists) return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
            return listening ? micant::abi::MICA_STATUS_SUCCESS : micant::abi::MICA_IPC_WOULD_BLOCK;
        }

        auto* e = resolveLocked(callerPid, req.handle);
        if (!e) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        auto& p = m_pipes[e->pipeIdx];

        if (req.fsctlCode == micant::abi::MICA_FSCTL_PIPE_LISTEN) {
            if (p.isAnonymous || !e->isServerSide) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            if (p.state == PipeState::Connected) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_PIPE_CONNECTED;
            }
            if (p.state == PipeState::Disconnected) {
                p.s2c.clear();
                p.c2s.clear();
                p.state = PipeState::Listening;
            }
            unlockIrqRestore(flags);
            return micant::abi::MICA_IPC_WOULD_BLOCK;
        }

        if (req.fsctlCode == micant::abi::MICA_FSCTL_PIPE_DISCONNECT) {
            if (p.isAnonymous || !e->isServerSide) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            p.state = PipeState::Disconnected;
            p.disconnectGen++;
            e->disconnectGen = p.disconnectGen;
            p.s2c.clear();
            p.c2s.clear();
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_SUCCESS;
        }

        if (req.fsctlCode == micant::abi::MICA_FSCTL_PIPE_PEEK) {
            PipeStreamBuf& stream = e->isServerSide ? p.c2s : p.s2c;
            req.outTotalBytesAvail = stream.count;
            uint32_t msgBytes = (p.messageMode && stream.msgCount > 0) ? stream.msgLens[stream.msgHead] : stream.count;
            uint32_t toPeek = (req.outBufLen < msgBytes) ? req.outBufLen : msgBytes;
            if (peekDst && toPeek > 0) {
                stream.peekBytes(peekDst, toPeek);
            }
            req.outBytesRead = toPeek;
            req.outBytesLeftThisMsg = (msgBytes > toPeek) ? (msgBytes - toPeek) : 0u;
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_SUCCESS;
        }

        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }

    uint32_t duplicateHandle(
        uint32_t srcPid, uint64_t srcHandle, uint32_t dstPid,
        uint32_t handleAttributes, uint32_t options, uint64_t& outHandle
    ) noexcept {
        outHandle = 0;
        uint64_t flags = lockIrqSave();
        auto* se = resolveLocked(srcPid, srcHandle);
        if (!se) { unlockIrqRestore(flags); return micant::abi::MICA_STATUS_INVALID_HANDLE; }
        uint32_t pipeIdx = se->pipeIdx;
        bool isSrv = se->isServerSide;
        uint32_t attrs = handleAttributes;
        int dIdx = getOrCreateTableLocked(dstPid);
        if (dIdx < 0) { unlockIrqRestore(flags); return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES; }
        uint64_t h = allocHandleLocked(dIdx, pipeIdx, isSrv, attrs, -1);
        if (h == 0) { unlockIrqRestore(flags); return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES; }
        if ((options & 0x00000001u /*DUPLICATE_CLOSE_SOURCE*/) != 0u) {
            if (auto* se2 = resolveLocked(srcPid, srcHandle)) {
                *se2 = PipeHandleEntry{};
                if (m_activeHandles > 0) m_activeHandles--;
                auto& p = m_pipes[pipeIdx];
                if (isSrv && p.serverRefCount > 0) p.serverRefCount--;
                if (!isSrv && p.clientRefCount > 0) p.clientRefCount--;
            }
        }
        outHandle = h;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t setHandleInfo(uint32_t callerPid, uint64_t handle, uint32_t mask, uint32_t flagsVal) noexcept {
        uint64_t flags = lockIrqSave();
        auto* e = resolveLocked(callerPid, handle);
        if (!e) { unlockIrqRestore(flags); return micant::abi::MICA_STATUS_INVALID_HANDLE; }
        if (mask & micant::abi::MICA_HANDLE_FLAG_INHERIT) {
            if (flagsVal & micant::abi::MICA_HANDLE_FLAG_INHERIT) e->attributes |= micant::abi::MICA_OBJ_INHERIT;
            else                                                  e->attributes &= ~micant::abi::MICA_OBJ_INHERIT;
        }
        if (mask & micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE) {
            if (flagsVal & micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE) e->attributes |= micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE;
            else                                                             e->attributes &= ~micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE;
        }
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t closeHandle(uint32_t callerPid, uint64_t handle) noexcept {
        uint64_t flags = lockIrqSave();
        auto* e = resolveLocked(callerPid, handle);
        if (!e) { unlockIrqRestore(flags); return micant::abi::MICA_STATUS_INVALID_HANDLE; }
        if ((e->attributes & micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE) != 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_HANDLE_NOT_CLOSABLE;
        }
        uint32_t pipeIdx = e->pipeIdx;
        bool isSrv = e->isServerSide;
        *e = PipeHandleEntry{};
        if (m_activeHandles > 0) m_activeHandles--;
        auto& p = m_pipes[pipeIdx];
        if (isSrv && p.serverRefCount > 0) p.serverRefCount--;
        if (!isSrv && p.clientRefCount > 0) p.clientRefCount--;
        maybeDestroyPipeLocked(pipeIdx);
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    size_t inheritHandlesToChild(uint32_t parentPid, uint32_t childPid) noexcept {
        if (parentPid == 0 || childPid == 0 || parentPid == childPid) return 0;
        uint64_t flags = lockIrqSave();
        int pIdx = findTableLocked(parentPid);
        if (pIdx < 0) { unlockIrqRestore(flags); return 0; }
        int cIdx = -1;
        size_t inherited = 0;
        for (size_t s = 0; s < HANDLES_PER_PROC; ++s) {
            const auto& ent = m_tables[pIdx].entries[s];
            if (!ent.inUse || (ent.attributes & micant::abi::MICA_OBJ_INHERIT) == 0) continue;
            if (cIdx < 0) {
                cIdx = getOrCreateTableLocked(childPid);
                if (cIdx < 0) break;
            }
            if (allocHandleLocked(cIdx, ent.pipeIdx, ent.isServerSide, ent.attributes, static_cast<int>(s)) != 0) {
                inherited++;
            }
        }
        unlockIrqRestore(flags);
        return inherited;
    }

    bool inheritSpecificHandleToChild(uint32_t parentPid, uint32_t childPid, uint64_t parentHandle) noexcept {
        if (!isPipeHandle(parentHandle)) return false;
        uint64_t flags = lockIrqSave();
        auto* pe = resolveLocked(parentPid, parentHandle);
        if (!pe) { unlockIrqRestore(flags); return false; }
        int slot = decodeSlot(parentHandle);
        int cIdx = getOrCreateTableLocked(childPid);
        if (cIdx < 0 || slot < 0) { unlockIrqRestore(flags); return false; }
        if (m_tables[cIdx].entries[slot].inUse) {
            // Already inherited via OBJ_INHERIT pass!
            unlockIrqRestore(flags);
            return true;
        }
        uint64_t h = allocHandleLocked(cIdx, pe->pipeIdx, pe->isServerSide, pe->attributes, slot);
        unlockIrqRestore(flags);
        return h != 0;
    }

    void cleanupProcessPipes(uint32_t dyingPid) noexcept {
        if (dyingPid == 0) return;
        uint64_t flags = lockIrqSave();
        int tblIdx = findTableLocked(dyingPid);
        if (tblIdx >= 0) {
            auto& tbl = m_tables[tblIdx];
            for (size_t s = 0; s < HANDLES_PER_PROC; ++s) {
                if (!tbl.entries[s].inUse) continue;
                uint32_t pipeIdx = tbl.entries[s].pipeIdx;
                bool isSrv = tbl.entries[s].isServerSide;
                tbl.entries[s] = PipeHandleEntry{};
                if (m_activeHandles > 0) m_activeHandles--;
                if (pipeIdx < MAX_PIPES && m_pipes[pipeIdx].inUse) {
                    if (isSrv && m_pipes[pipeIdx].serverRefCount > 0) m_pipes[pipeIdx].serverRefCount--;
                    if (!isSrv && m_pipes[pipeIdx].clientRefCount > 0) m_pipes[pipeIdx].clientRefCount--;
                    maybeDestroyPipeLocked(pipeIdx);
                }
            }
            tbl = ProcPipeTable{};
        }
        unlockIrqRestore(flags);
    }

    void fillTelemetry(micant::abi::MicaIpcTelemetry& out) noexcept {
        uint64_t flags = lockIrqSave();
        out.activePipes                 = m_activePipes;
        out.activePipeHandles           = m_activeHandles;
        out.totalPipesCreated           = m_totalCreated;
        out.totalPipesDestroyed         = m_totalDestroyed;
        out.totalPipeBytesTransferred   = m_totalBytes;
        out.totalPipeMessagesTransferred = m_totalMessages;
        out.totalBrokenPipes            = m_totalBroken;
        unlockIrqRestore(flags);
    }
};

// ============================================================================
// 2. Authentic Windows NT ALPC Local Procedure Call Port Engine
// ============================================================================

class BareMetalAlpcManager {
public:
    static constexpr size_t MAX_PORTS          = 16;
    static constexpr size_t MAX_QUEUE_DEPTH    = 8;
    static constexpr size_t MAX_PROC_TABLES    = 64;
    static constexpr size_t HANDLES_PER_PROC   = 16;
    static constexpr size_t MAX_ALPC_SECTIONS  = 16;
    static constexpr size_t MAX_ALPC_SEC_PAGES = 4;
    static constexpr size_t MAX_ALPC_SEC_VIEWS = 32;

private:
    enum class AlpcPortKind : uint8_t {
        Free        = 0,
        Connection  = 1, // Server listening port (\RPC Control\...)
        ServerComm  = 2, // Server-side per-client communication port
        ClientComm  = 3  // Client-side communication port
    };

    struct MsgQueue {
        micant::abi::MicaAlpcMessagePacket items[MAX_QUEUE_DEPTH]{};
        uint32_t head{0};
        uint32_t tail{0};
        uint32_t count{0};

        bool push(const micant::abi::MicaAlpcMessagePacket& pkt) noexcept {
            if (count >= MAX_QUEUE_DEPTH) return false;
            items[tail] = pkt;
            tail = (tail + 1u) % MAX_QUEUE_DEPTH;
            count++;
            return true;
        }

        bool pop(micant::abi::MicaAlpcMessagePacket& out) noexcept {
            if (count == 0) return false;
            out = items[head];
            head = (head + 1u) % MAX_QUEUE_DEPTH;
            count--;
            return true;
        }
    };

    struct AlpcPortObject {
        bool         inUse{false};
        AlpcPortKind kind{AlpcPortKind::Free};
        char         name[64]{};
        uint32_t     ownerPid{0};
        uint32_t     refCount{0};
        int32_t      peerPortIdx{-1};    // ServerComm <-> ClientComm link
        int32_t      connPortIdx{-1};    // ServerComm -> parent Connection port
        uint64_t     portContext{0};
        bool         connected{false};
        bool         rejected{false};
        bool         peerClosed{false};
        uint32_t     pendingConnMsgId{0};
        MsgQueue     inbox{};
    };

    struct AlpcHandleEntry {
        bool     inUse{false};
        uint32_t portIdx{0};
    };

    struct ProcAlpcTable {
        bool            inUse{false};
        uint32_t        ownerPid{0};
        AlpcHandleEntry entries[HANDLES_PER_PROC]{};
    };

    // Milestone 140: True Cross-CR3 Zero-Copy ALPC Port Section & View Objects
    struct AlpcPortSection {
        bool     inUse{false};
        bool     sectionHandleOpen{false};
        uint32_t sectionId{0};
        uint32_t ownerPid{0};
        uint64_t creatorCr3{0};
        uint32_t pageCount{0};
        uint32_t viewRefCount{0};
        uint64_t physPages[MAX_ALPC_SEC_PAGES]{};
    };

    struct AlpcSectionView {
        bool     inUse{false};
        uint32_t secIdx{0};
        uint32_t ownerPid{0};
        uint64_t ownerCr3{0};
        uint64_t baseVa{0};
        uint32_t pageCount{0};
    };

    AlpcPortObject    m_ports[MAX_PORTS]{};
    ProcAlpcTable     m_tables[MAX_PROC_TABLES]{};
    AlpcPortSection   m_alpcSections[MAX_ALPC_SECTIONS]{};
    AlpcSectionView   m_alpcViews[MAX_ALPC_SEC_VIEWS]{};
    uint32_t          m_nextMessageId{1001};
    uint32_t          m_nextAlpcSecId{1};
    volatile uint32_t m_lock{0};

    uint32_t m_activePorts{0};
    uint32_t m_activeHandles{0};
    uint64_t m_totalCreated{0};
    uint64_t m_totalDestroyed{0};
    uint64_t m_totalConnections{0};
    uint64_t m_totalMessages{0};
    uint64_t m_totalRoundTrips{0};
    uint64_t m_alpcSectionsCreated{0};
    uint64_t m_alpcSectionViewsMapped{0};
    uint64_t m_alpcSectionCrossCr3Maps{0};
    uint64_t m_alpcSectionViewsActive{0};
    uint64_t m_alpcSectionsActive{0};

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

    static char toLower(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    }

    static bool equalICase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLower(*a++) != toLower(*b++)) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static uint64_t encodeHandle(size_t slot) noexcept {
        return micant::abi::MICA_ALPC_HANDLE_TAG | static_cast<uint64_t>((slot + 1) * 4);
    }

    static int decodeSlot(uint64_t h) noexcept {
        if ((h & 0xFF000000ULL) != micant::abi::MICA_ALPC_HANDLE_TAG) return -1;
        uint64_t low = h & 0x00FFFFFFULL;
        if (low < 4 || (low & 3ULL) != 0) return -1;
        size_t s = static_cast<size_t>((low / 4) - 1);
        return (s < HANDLES_PER_PROC) ? static_cast<int>(s) : -1;
    }

    int findTableLocked(uint32_t pid) const noexcept {
        for (size_t i = 0; i < MAX_PROC_TABLES; ++i) {
            if (m_tables[i].inUse && m_tables[i].ownerPid == pid) return static_cast<int>(i);
        }
        return -1;
    }

    int getOrCreateTableLocked(uint32_t pid) noexcept {
        int idx = findTableLocked(pid);
        if (idx >= 0) return idx;
        if (pid == 0) return -1;
        for (size_t i = 0; i < MAX_PROC_TABLES; ++i) {
            if (!m_tables[i].inUse) {
                m_tables[i] = ProcAlpcTable{};
                m_tables[i].inUse = true;
                m_tables[i].ownerPid = pid;
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    uint64_t allocHandleLocked(int tblIdx, uint32_t portIdx) noexcept {
        auto& tbl = m_tables[tblIdx];
        for (size_t s = 0; s < HANDLES_PER_PROC; ++s) {
            if (!tbl.entries[s].inUse) {
                tbl.entries[s].inUse = true;
                tbl.entries[s].portIdx = portIdx;
                m_ports[portIdx].refCount++;
                m_activeHandles++;
                return encodeHandle(s);
            }
        }
        return 0;
    }

    int allocPortLocked() noexcept {
        for (size_t i = 0; i < MAX_PORTS; ++i) {
            if (!m_ports[i].inUse) {
                m_ports[i] = AlpcPortObject{};
                m_ports[i].inUse = true;
                m_activePorts++;
                m_totalCreated++;
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    AlpcHandleEntry* resolveLocked(uint32_t pid, uint64_t h) noexcept {
        int slot = decodeSlot(h);
        if (slot < 0) return nullptr;
        int tblIdx = findTableLocked(pid);
        if (tblIdx < 0) return nullptr;
        auto& e = m_tables[tblIdx].entries[slot];
        if (!e.inUse || e.portIdx >= MAX_PORTS || !m_ports[e.portIdx].inUse) return nullptr;
        return &e;
    }

    void closePortRefLocked(uint32_t portIdx) noexcept {
        if (portIdx >= MAX_PORTS || !m_ports[portIdx].inUse) return;
        auto& p = m_ports[portIdx];
        if (p.refCount > 0) p.refCount--;
        if (p.refCount == 0) {
            // Notify linked peer port that this endpoint closed!
            if (p.peerPortIdx >= 0 && static_cast<size_t>(p.peerPortIdx) < MAX_PORTS && m_ports[p.peerPortIdx].inUse) {
                auto& peer = m_ports[p.peerPortIdx];
                peer.peerClosed = true;
                peer.peerPortIdx = -1;
                micant::abi::MicaAlpcMessagePacket closedPkt{};
                closedPkt.header.type        = micant::abi::MICA_LPC_PORT_CLOSED;
                closedPkt.header.totalLength = sizeof(micant::abi::MicaAlpcPortMessage);
                closedPkt.header.clientPid   = p.ownerPid;
                closedPkt.header.contextValue = peer.portContext;
                peer.inbox.push(closedPkt);
                if (peer.kind == AlpcPortKind::ServerComm && peer.connPortIdx >= 0 &&
                    static_cast<size_t>(peer.connPortIdx) < MAX_PORTS && m_ports[peer.connPortIdx].inUse) {
                    m_ports[peer.connPortIdx].inbox.push(closedPkt);
                }
            }
            p = AlpcPortObject{};
            if (m_activePorts > 0) m_activePorts--;
            m_totalDestroyed++;
        }
    }

public:
    static BareMetalAlpcManager& get() noexcept {
        static BareMetalAlpcManager instance;
        return instance;
    }

    [[nodiscard]] static bool isAlpcHandle(uint64_t h) noexcept {
        return (h & 0xFF000000ULL) == micant::abi::MICA_ALPC_HANDLE_TAG;
    }

    uint32_t createPort(uint32_t callerPid, const char* portName, uint64_t& outHandle) noexcept {
        outHandle = 0;
        if (!portName || portName[0] == '\0') return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_PORTS; ++i) {
            if (m_ports[i].inUse && m_ports[i].kind == AlpcPortKind::Connection &&
                equalICase(m_ports[i].name, portName)) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS;
            }
        }
        int tblIdx = getOrCreateTableLocked(callerPid);
        int pIdx   = allocPortLocked();
        if (tblIdx < 0 || pIdx < 0) {
            if (pIdx >= 0) { m_ports[pIdx] = AlpcPortObject{}; m_activePorts--; m_totalDestroyed++; }
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        auto& p = m_ports[pIdx];
        p.kind     = AlpcPortKind::Connection;
        p.ownerPid = callerPid;
        size_t i = 0;
        while (portName[i] && i + 1 < sizeof(p.name)) { p.name[i] = portName[i]; ++i; }
        p.name[i] = '\0';

        uint64_t h = allocHandleLocked(tblIdx, static_cast<uint32_t>(pIdx));
        if (h == 0) {
            m_ports[pIdx] = AlpcPortObject{};
            m_activePorts--;
            m_totalDestroyed++;
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        unlockIrqRestore(flags);
        outHandle = h;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint64_t connectPort(
        uint32_t callerPid,
        uint32_t callerTid,
        micant::abi::MicaAlpcConnectPortReq& req,
        const uint8_t* connectPayload,
        uint8_t* outReplyBuf,
        uint32_t replyBufCap
    ) noexcept {
        uint64_t flags = lockIrqSave();
        if (req.internalState == 0) {
            // Phase 1: Look up Connection port & enqueue LPC_CONNECTION_REQUEST
            int connIdx = -1;
            for (size_t i = 0; i < MAX_PORTS; ++i) {
                if (m_ports[i].inUse && m_ports[i].kind == AlpcPortKind::Connection &&
                    equalICase(m_ports[i].name, req.portName)) {
                    connIdx = static_cast<int>(i);
                    break;
                }
            }
            if (connIdx < 0) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND;
            }
            int tblIdx = getOrCreateTableLocked(callerPid);
            int cliIdx = allocPortLocked();
            if (tblIdx < 0 || cliIdx < 0) {
                if (cliIdx >= 0) { m_ports[cliIdx] = AlpcPortObject{}; m_activePorts--; m_totalDestroyed++; }
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            }
            uint64_t hCli = allocHandleLocked(tblIdx, static_cast<uint32_t>(cliIdx));
            if (hCli == 0) {
                m_ports[cliIdx] = AlpcPortObject{};
                m_activePorts--;
                m_totalDestroyed++;
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            }
            uint32_t msgId = m_nextMessageId++;
            auto& cli = m_ports[cliIdx];
            cli.kind             = AlpcPortKind::ClientComm;
            cli.ownerPid         = callerPid;
            cli.connPortIdx      = connIdx;
            cli.pendingConnMsgId = msgId;

            micant::abi::MicaAlpcMessagePacket pkt{};
            uint32_t copyLen = (req.connectDataLen > micant::abi::MICA_ALPC_MAX_PAYLOAD)
                ? micant::abi::MICA_ALPC_MAX_PAYLOAD : req.connectDataLen;
            pkt.header.dataLength   = static_cast<uint16_t>(copyLen);
            pkt.header.totalLength  = static_cast<uint16_t>(sizeof(micant::abi::MicaAlpcPortMessage) + copyLen);
            pkt.header.type         = micant::abi::MICA_LPC_CONNECTION_REQUEST;
            pkt.header.clientPid    = callerPid;
            pkt.header.clientTid    = callerTid;
            pkt.header.messageId    = msgId;
            pkt.header.contextValue = static_cast<uint64_t>(cliIdx);
            if (connectPayload && copyLen > 0) {
                std::memcpy(pkt.data, connectPayload, copyLen);
            }
            if (!m_ports[connIdx].inbox.push(pkt)) {
                int s = decodeSlot(hCli);
                if (s >= 0) { m_tables[tblIdx].entries[s] = AlpcHandleEntry{}; m_activeHandles--; }
                closePortRefLocked(static_cast<uint32_t>(cliIdx));
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            }
            req.outClientPortHandle = hCli;
            req.internalState       = static_cast<uint32_t>(cliIdx + 1);
            unlockIrqRestore(flags);
            return micant::abi::MICA_IPC_WOULD_BLOCK;
        }

        // Phase 2 (Retry after server accepts/rejects): check client port status
        size_t cliIdx = static_cast<size_t>(req.internalState - 1);
        if (cliIdx >= MAX_PORTS || !m_ports[cliIdx].inUse) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_PORT_DISCONNECTED;
        }
        auto& cli = m_ports[cliIdx];
        if (!cli.connected && !cli.rejected && !cli.peerClosed) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_IPC_WOULD_BLOCK;
        }
        if (cli.rejected || cli.peerClosed) {
            uint64_t hCli = req.outClientPortHandle;
            req.outClientPortHandle = 0;
            req.internalState = 0;
            int tblIdx = findTableLocked(callerPid);
            int s = decodeSlot(hCli);
            if (tblIdx >= 0 && s >= 0 && m_tables[tblIdx].entries[s].inUse) {
                m_tables[tblIdx].entries[s] = AlpcHandleEntry{};
                if (m_activeHandles > 0) m_activeHandles--;
                closePortRefLocked(static_cast<uint32_t>(cliIdx));
            }
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_PORT_CONNECTION_REFUSED;
        }

        // Pull optional accept reply payload from client inbox if server sent one
        req.outConnectDataLen = 0;
        micant::abi::MicaAlpcMessagePacket rep{};
        if (cli.inbox.pop(rep)) {
            uint32_t n = (rep.header.dataLength < replyBufCap) ? rep.header.dataLength : replyBufCap;
            if (outReplyBuf && n > 0) std::memcpy(outReplyBuf, rep.data, n);
            req.outConnectDataLen = rep.header.dataLength;
        }
        req.internalState = 0;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t acceptConnectPort(
        uint32_t callerPid,
        const micant::abi::MicaAlpcAcceptPortReq& req,
        const uint8_t* replyData,
        uint64_t& outServerCommH
    ) noexcept {
        outServerCommH = 0;
        uint64_t flags = lockIrqSave();
        auto* connEnt = resolveLocked(callerPid, req.connectionPortHandle);
        if (!connEnt || m_ports[connEnt->portIdx].kind != AlpcPortKind::Connection) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        int cliIdx = -1;
        for (size_t i = 0; i < MAX_PORTS; ++i) {
            if (m_ports[i].inUse && m_ports[i].kind == AlpcPortKind::ClientComm &&
                m_ports[i].connPortIdx == static_cast<int32_t>(connEnt->portIdx) &&
                m_ports[i].pendingConnMsgId == req.messageId && !m_ports[i].connected && !m_ports[i].rejected) {
                cliIdx = static_cast<int>(i);
                break;
            }
        }
        if (cliIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        if (req.acceptConnection == 0) {
            m_ports[cliIdx].rejected = true;
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_SUCCESS;
        }

        int tblIdx = getOrCreateTableLocked(callerPid);
        int srvIdx = allocPortLocked();
        if (tblIdx < 0 || srvIdx < 0) {
            if (srvIdx >= 0) { m_ports[srvIdx] = AlpcPortObject{}; m_activePorts--; m_totalDestroyed++; }
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        uint64_t hSrv = allocHandleLocked(tblIdx, static_cast<uint32_t>(srvIdx));
        if (hSrv == 0) {
            m_ports[srvIdx] = AlpcPortObject{};
            m_activePorts--;
            m_totalDestroyed++;
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        auto& srv = m_ports[srvIdx];
        auto& cli = m_ports[cliIdx];
        srv.kind        = AlpcPortKind::ServerComm;
        srv.ownerPid    = callerPid;
        srv.connPortIdx = static_cast<int32_t>(connEnt->portIdx);
        srv.peerPortIdx = cliIdx;
        srv.portContext = req.portContext;
        srv.connected   = true;

        cli.peerPortIdx = srvIdx;
        cli.connected   = true;
        m_totalConnections++;

        if (replyData && req.replyDataLen > 0) {
            micant::abi::MicaAlpcMessagePacket rep{};
            uint32_t n = (req.replyDataLen > micant::abi::MICA_ALPC_MAX_PAYLOAD)
                ? micant::abi::MICA_ALPC_MAX_PAYLOAD : req.replyDataLen;
            rep.header.dataLength  = static_cast<uint16_t>(n);
            rep.header.totalLength = static_cast<uint16_t>(sizeof(micant::abi::MicaAlpcPortMessage) + n);
            rep.header.type        = micant::abi::MICA_LPC_REPLY;
            rep.header.clientPid   = callerPid;
            rep.header.messageId   = req.messageId;
            std::memcpy(rep.data, replyData, n);
            cli.inbox.push(rep);
        }

        unlockIrqRestore(flags);
        outServerCommH = hSrv;
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint64_t sendWaitReceive(
        uint32_t callerPid,
        uint32_t callerTid,
        micant::abi::MicaAlpcSendWaitRecvReq& req,
        const micant::abi::MicaAlpcMessagePacket* sendPkt,
        micant::abi::MicaAlpcMessagePacket* recvPkt
    ) noexcept {
        uint64_t flags = lockIrqSave();
        auto* ent = resolveLocked(callerPid, req.portHandle);
        if (!ent) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        auto& port = m_ports[ent->portIdx];

        // --- Phase 1: Optional Send (skip if already sent on prior blocking retry!) ---
        if (sendPkt && (req.flags & micant::abi::MICA_ALPC_INTERNAL_SENT) == 0) {
            int32_t targetIdx = -1;
            uint16_t msgType = sendPkt->header.type;
            if (port.kind == AlpcPortKind::ClientComm) {
                if (port.peerClosed || port.peerPortIdx < 0) {
                    unlockIrqRestore(flags);
                    return micant::abi::MICA_STATUS_PORT_DISCONNECTED;
                }
                // Client sends directly to Server's Connection port inbox (authentic NT ALPC!)
                targetIdx = (m_ports[port.peerPortIdx].connPortIdx >= 0 &&
                             m_ports[m_ports[port.peerPortIdx].connPortIdx].inUse)
                    ? m_ports[port.peerPortIdx].connPortIdx
                    : port.peerPortIdx;
                if (msgType == 0) msgType = micant::abi::MICA_LPC_REQUEST;
            } else if (port.kind == AlpcPortKind::ServerComm) {
                if (port.peerClosed || port.peerPortIdx < 0) {
                    unlockIrqRestore(flags);
                    return micant::abi::MICA_STATUS_PORT_DISCONNECTED;
                }
                targetIdx = port.peerPortIdx;
                if (msgType == 0) msgType = micant::abi::MICA_LPC_REPLY;
            } else if (port.kind == AlpcPortKind::Connection) {
                // Server replying on Connection port by matching ClientPid / MessageId!
                for (size_t i = 0; i < MAX_PORTS; ++i) {
                    if (m_ports[i].inUse && m_ports[i].kind == AlpcPortKind::ClientComm &&
                        m_ports[i].connPortIdx == static_cast<int32_t>(ent->portIdx) &&
                        (sendPkt->header.clientPid == 0 || m_ports[i].ownerPid == sendPkt->header.clientPid)) {
                        targetIdx = static_cast<int32_t>(i);
                        break;
                    }
                }
                if (targetIdx < 0) {
                    unlockIrqRestore(flags);
                    return micant::abi::MICA_STATUS_PORT_DISCONNECTED;
                }
                if (msgType == 0) msgType = micant::abi::MICA_LPC_REPLY;
            }

            if (targetIdx < 0 || static_cast<size_t>(targetIdx) >= MAX_PORTS || !m_ports[targetIdx].inUse) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_PORT_DISCONNECTED;
            }

            micant::abi::MicaAlpcMessagePacket outPkt = *sendPkt;
            uint16_t dLen = (outPkt.header.dataLength > micant::abi::MICA_ALPC_MAX_PAYLOAD)
                ? static_cast<uint16_t>(micant::abi::MICA_ALPC_MAX_PAYLOAD)
                : outPkt.header.dataLength;
            outPkt.header.dataLength  = dLen;
            outPkt.header.totalLength = static_cast<uint16_t>(sizeof(micant::abi::MicaAlpcPortMessage) + dLen);
            outPkt.header.type        = msgType;
            // Kernel stamps unforgeable ClientId & MessageId!
            outPkt.header.clientPid   = callerPid;
            outPkt.header.clientTid   = callerTid;
            if (msgType == micant::abi::MICA_LPC_REQUEST || outPkt.header.messageId == 0) {
                outPkt.header.messageId = m_nextMessageId++;
            }
            if (port.kind == AlpcPortKind::ClientComm && port.peerPortIdx >= 0) {
                outPkt.header.contextValue = m_ports[port.peerPortIdx].portContext;
            }
            if (!m_ports[targetIdx].inbox.push(outPkt)) {
                unlockIrqRestore(flags);
                return micant::abi::MICA_IPC_WOULD_BLOCK;
            }
            m_totalMessages++;
            if (msgType == micant::abi::MICA_LPC_REPLY) {
                m_totalRoundTrips++;
            }
            req.pendingReplyMsgId = outPkt.header.messageId;
            req.flags |= micant::abi::MICA_ALPC_INTERNAL_SENT;
        }

        // --- Phase 2: Optional Receive (blocks across CR3s until message/reply arrives!) ---
        if (!recvPkt) {
            req.flags &= ~micant::abi::MICA_ALPC_INTERNAL_SENT;
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_SUCCESS;
        }

        if (port.inbox.pop(*recvPkt)) {
            req.flags &= ~micant::abi::MICA_ALPC_INTERNAL_SENT;
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_SUCCESS;
        }
        if (port.peerClosed) {
            req.flags &= ~micant::abi::MICA_ALPC_INTERNAL_SENT;
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_PORT_DISCONNECTED;
        }

        unlockIrqRestore(flags);
        return micant::abi::MICA_IPC_WOULD_BLOCK;
    }

    uint32_t closeHandle(uint32_t callerPid, uint64_t handle) noexcept {
        uint64_t flags = lockIrqSave();
        auto* e = resolveLocked(callerPid, handle);
        if (!e) { unlockIrqRestore(flags); return micant::abi::MICA_STATUS_INVALID_HANDLE; }
        uint32_t portIdx = e->portIdx;
        *e = AlpcHandleEntry{};
        if (m_activeHandles > 0) m_activeHandles--;
        closePortRefLocked(portIdx);
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    void tryReclaimAlpcSectionLocked(size_t secIdx) noexcept {
        if (secIdx >= MAX_ALPC_SECTIONS) return;
        auto& sec = m_alpcSections[secIdx];
        if (!sec.inUse || sec.sectionHandleOpen || sec.viewRefCount != 0u) return;
        auto& pfn = mm_baremetal::BareMetalPfnAllocator::get();
        for (uint32_t p = 0; p < sec.pageCount && p < MAX_ALPC_SEC_PAGES; ++p) {
            if (sec.physPages[p] != 0ULL) {
                pfn.freePage(sec.physPages[p]);
                sec.physPages[p] = 0ULL;
            }
        }
        sec = AlpcPortSection{};
        if (m_alpcSectionsActive > 0ULL) m_alpcSectionsActive--;
    }

    void cleanupProcessPorts(uint32_t dyingPid) noexcept {
        if (dyingPid == 0) return;
        uint64_t flags = lockIrqSave();
        // Zero-leak teardown of any lingering ALPC Section Views belonging to dyingPid
        for (size_t i = 0; i < MAX_ALPC_SEC_VIEWS; ++i) {
            auto& v = m_alpcViews[i];
            if (!v.inUse || v.ownerPid != dyingPid) continue;
            if (v.ownerCr3 != 0ULL && v.baseVa != 0ULL) {
                for (uint32_t p = 0; p < v.pageCount; ++p) {
                    mm_baremetal::BareMetalPaging::unmapVirtualPage(
                        v.ownerCr3, v.baseVa + static_cast<uint64_t>(p) * mm_baremetal::PAGE_SIZE_4KB, false
                    );
                }
            }
            uint32_t sIdx = v.secIdx;
            v = AlpcSectionView{};
            if (m_alpcSectionViewsActive > 0ULL) m_alpcSectionViewsActive--;
            if (sIdx < MAX_ALPC_SECTIONS && m_alpcSections[sIdx].inUse) {
                if (m_alpcSections[sIdx].viewRefCount > 0u) m_alpcSections[sIdx].viewRefCount--;
                tryReclaimAlpcSectionLocked(sIdx);
            }
        }
        for (size_t i = 0; i < MAX_ALPC_SECTIONS; ++i) {
            if (m_alpcSections[i].inUse && m_alpcSections[i].ownerPid == dyingPid) {
                m_alpcSections[i].sectionHandleOpen = false;
                tryReclaimAlpcSectionLocked(i);
            }
        }
        int tblIdx = findTableLocked(dyingPid);
        if (tblIdx >= 0) {
            auto& tbl = m_tables[tblIdx];
            for (size_t s = 0; s < HANDLES_PER_PROC; ++s) {
                if (!tbl.entries[s].inUse) continue;
                uint32_t portIdx = tbl.entries[s].portIdx;
                tbl.entries[s] = AlpcHandleEntry{};
                if (m_activeHandles > 0) m_activeHandles--;
                closePortRefLocked(portIdx);
            }
            tbl = ProcAlpcTable{};
        }
        unlockIrqRestore(flags);
    }

    // Milestone 140: Enumerate active Connection ports for unified \RPC Control namespace
    uint32_t enumerateConnectionPortNames(char outNames[][64], uint32_t maxCount) noexcept {
        uint64_t flags = lockIrqSave();
        uint32_t count = 0u;
        for (size_t i = 0; i < MAX_PORTS && count < maxCount; ++i) {
            if (!m_ports[i].inUse || m_ports[i].kind != AlpcPortKind::Connection) continue;
            const char* p = m_ports[i].name;
            const char* pfx = "\\RPC Control\\";
            size_t k = 0;
            bool matchPfx = true;
            while (pfx[k]) {
                if (toLower(p[k]) != toLower(pfx[k])) { matchPfx = false; break; }
                ++k;
            }
            if (matchPfx) p += k;
            else if (p[0] == '\\') ++p;
            size_t j = 0;
            while (p[j] && j + 1 < 64u) { outNames[count][j] = p[j]; ++j; }
            outNames[count][j] = '\0';
            if (outNames[count][0] != '\0') count++;
        }
        unlockIrqRestore(flags);
        return count;
    }

    uint32_t getActiveConnectionPortCount() noexcept {
        uint64_t flags = lockIrqSave();
        uint32_t count = 0u;
        for (size_t i = 0; i < MAX_PORTS; ++i) {
            if (m_ports[i].inUse && m_ports[i].kind == AlpcPortKind::Connection) count++;
        }
        unlockIrqRestore(flags);
        return count;
    }

    // Milestone 140: True 2-Process Cross-CR3 Zero-Copy ALPC Port Section Sharing!
    uint32_t createPortSection(
        uint32_t callerPid,
        uint64_t callerCr3,
        uint64_t portHandle,
        uint64_t requestedSize,
        uint64_t& outSecHandle,
        uint64_t& outPhys0,
        uint32_t& outPageCount
    ) noexcept {
        outSecHandle = 0;
        outPhys0     = 0;
        outPageCount = 0;
        if (requestedSize == 0ULL) requestedSize = mm_baremetal::PAGE_SIZE_4KB;
        uint64_t pages64 = (requestedSize + mm_baremetal::PAGE_MASK_4KB) / mm_baremetal::PAGE_SIZE_4KB;
        if (pages64 == 0ULL || pages64 > MAX_ALPC_SEC_PAGES) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        uint32_t pageCount = static_cast<uint32_t>(pages64);

        uint64_t flags = lockIrqSave();
        if (!resolveLocked(callerPid, portHandle)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        int freeSec = -1;
        for (size_t i = 0; i < MAX_ALPC_SECTIONS; ++i) {
            if (!m_alpcSections[i].inUse) { freeSec = static_cast<int>(i); break; }
        }
        if (freeSec < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        auto& pfn = mm_baremetal::BareMetalPfnAllocator::get();
        auto& sec = m_alpcSections[freeSec];
        sec = AlpcPortSection{};
        for (uint32_t p = 0; p < pageCount; ++p) {
            uint64_t pa = pfn.allocatePage();
            if (pa == 0ULL) {
                for (uint32_t r = 0; r < p; ++r) pfn.freePage(sec.physPages[r]);
                sec = AlpcPortSection{};
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            }
            std::memset(reinterpret_cast<void*>(pa), 0, mm_baremetal::PAGE_SIZE_4KB);
            sec.physPages[p] = pa;
        }

        uint32_t secId = m_nextAlpcSecId++;
        if (secId == 0u) secId = m_nextAlpcSecId++;
        sec.inUse             = true;
        sec.sectionHandleOpen = true;
        sec.sectionId         = secId;
        sec.ownerPid          = callerPid;
        sec.creatorCr3        = callerCr3;
        sec.pageCount         = pageCount;
        sec.viewRefCount      = 0u;
        m_alpcSectionsCreated++;
        m_alpcSectionsActive++;

        outSecHandle = micant::abi::MICA_ALPC_SEC_HANDLE_TAG | static_cast<uint64_t>(secId);
        outPhys0     = sec.physPages[0];
        outPageCount = pageCount;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t createSectionView(
        uint32_t callerPid,
        uint64_t callerCr3,
        mm_baremetal::BareMetalVadTable& vadTable,
        uint64_t portHandle,
        uint64_t secHandle,
        uint64_t& outBaseVa,
        uint64_t& outPhys0,
        uint32_t& outPageCount
    ) noexcept {
        outBaseVa    = 0;
        outPhys0     = 0;
        outPageCount = 0;
        if (callerCr3 == 0ULL || (secHandle & 0xFF000000ULL) != micant::abi::MICA_ALPC_SEC_HANDLE_TAG) {
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        uint32_t secId = static_cast<uint32_t>(secHandle & 0x00FFFFFFULL);

        uint64_t flags = lockIrqSave();
        if (!resolveLocked(callerPid, portHandle)) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        int secIdx = -1;
        for (size_t i = 0; i < MAX_ALPC_SECTIONS; ++i) {
            if (m_alpcSections[i].inUse && m_alpcSections[i].sectionId == secId) {
                secIdx = static_cast<int>(i);
                break;
            }
        }
        if (secIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        int freeView = -1;
        for (size_t i = 0; i < MAX_ALPC_SEC_VIEWS; ++i) {
            if (!m_alpcViews[i].inUse) { freeView = static_cast<int>(i); break; }
        }
        if (freeView < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }

        auto& sec = m_alpcSections[secIdx];
        size_t mappedBytes = static_cast<size_t>(sec.pageCount) * mm_baremetal::PAGE_SIZE_4KB;
        uint64_t baseVa = vadTable.allocateSectionVa(mappedBytes, mm_baremetal::PAGE_READWRITE);
        if (baseVa == 0ULL) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
        }
        uint64_t pteFlags = mm_baremetal::BareMetalPaging::win32ProtectToUserPteFlags(mm_baremetal::PAGE_READWRITE)
                          | mm_baremetal::PTE_SHARED_SECTION;
        for (uint32_t p = 0; p < sec.pageCount; ++p) {
            uint64_t va = baseVa + static_cast<uint64_t>(p) * mm_baremetal::PAGE_SIZE_4KB;
            if (!mm_baremetal::BareMetalPaging::mapVirtualPage(callerCr3, va, sec.physPages[p], pteFlags)) {
                for (uint32_t r = 0; r < p; ++r) {
                    mm_baremetal::BareMetalPaging::unmapVirtualPage(
                        callerCr3, baseVa + static_cast<uint64_t>(r) * mm_baremetal::PAGE_SIZE_4KB, false
                    );
                }
                vadTable.removeSectionVad(baseVa);
                unlockIrqRestore(flags);
                return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;
            }
        }

        auto& v = m_alpcViews[freeView];
        v.inUse     = true;
        v.secIdx    = static_cast<uint32_t>(secIdx);
        v.ownerPid  = callerPid;
        v.ownerCr3  = callerCr3;
        v.baseVa    = baseVa;
        v.pageCount = sec.pageCount;
        sec.viewRefCount++;
        m_alpcSectionViewsMapped++;
        m_alpcSectionViewsActive++;
        if (callerCr3 != sec.creatorCr3) {
            m_alpcSectionCrossCr3Maps++;
        }

        outBaseVa    = baseVa;
        outPhys0     = sec.physPages[0];
        outPageCount = sec.pageCount;
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    uint32_t deleteSectionView(
        uint32_t callerPid,
        uint64_t callerCr3,
        mm_baremetal::BareMetalVadTable& vadTable,
        uint64_t viewBaseVa,
        bool closeSectionHandle
    ) noexcept {
        uint64_t flags = lockIrqSave();
        int viewIdx = -1;
        for (size_t i = 0; i < MAX_ALPC_SEC_VIEWS; ++i) {
            if (m_alpcViews[i].inUse && m_alpcViews[i].ownerPid == callerPid &&
                m_alpcViews[i].baseVa == viewBaseVa) {
                viewIdx = static_cast<int>(i);
                break;
            }
        }
        if (viewIdx < 0) {
            unlockIrqRestore(flags);
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& v = m_alpcViews[viewIdx];
        uint32_t secIdx    = v.secIdx;
        uint32_t pageCount = v.pageCount;
        uint64_t cr3ToUnmap = (callerCr3 != 0ULL) ? callerCr3 : v.ownerCr3;
        for (uint32_t p = 0; p < pageCount; ++p) {
            mm_baremetal::BareMetalPaging::unmapVirtualPage(
                cr3ToUnmap, viewBaseVa + static_cast<uint64_t>(p) * mm_baremetal::PAGE_SIZE_4KB, false
            );
        }
        vadTable.removeSectionVad(viewBaseVa);
        v = AlpcSectionView{};
        if (m_alpcSectionViewsActive > 0ULL) m_alpcSectionViewsActive--;

        if (secIdx < MAX_ALPC_SECTIONS && m_alpcSections[secIdx].inUse) {
            auto& sec = m_alpcSections[secIdx];
            if (sec.viewRefCount > 0u) sec.viewRefCount--;
            if (closeSectionHandle && sec.ownerPid == callerPid) {
                sec.sectionHandleOpen = false;
            }
            tryReclaimAlpcSectionLocked(secIdx);
        }
        unlockIrqRestore(flags);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    void getAlpcSectionStats(
        uint64_t& outCreated,
        uint64_t& outViewsMapped,
        uint64_t& outCrossCr3Maps,
        uint64_t& outViewsActive,
        uint64_t& outSectionsActive
    ) noexcept {
        uint64_t flags = lockIrqSave();
        outCreated        = m_alpcSectionsCreated;
        outViewsMapped    = m_alpcSectionViewsMapped;
        outCrossCr3Maps   = m_alpcSectionCrossCr3Maps;
        outViewsActive    = m_alpcSectionViewsActive;
        outSectionsActive = m_alpcSectionsActive;
        unlockIrqRestore(flags);
    }

    void fillTelemetry(micant::abi::MicaIpcTelemetry& out) noexcept {
        uint64_t flags = lockIrqSave();
        out.activeAlpcPorts         = m_activePorts;
        out.activeAlpcHandles       = m_activeHandles;
        out.totalAlpcPortsCreated   = m_totalCreated;
        out.totalAlpcPortsDestroyed = m_totalDestroyed;
        out.totalAlpcConnections    = m_totalConnections;
        out.totalAlpcMessages       = m_totalMessages;
        out.totalAlpcRoundTrips     = m_totalRoundTrips;
        unlockIrqRestore(flags);
    }
};

} // namespace micant::km::ipc_baremetal
