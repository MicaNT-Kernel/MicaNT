#pragma once
/**
 * @file cab_mpr_xinput_dsound86_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 Executive for:
 *        - Windows Compression Engine (cabinet.dll 55th, Handle Tag 0x8C)
 *        - WNet Network Provider Router (mpr.dll 56th, Handle Tag 0x8E)
 *        - XInput Gamepad Controller Engine (xinput1_4.dll 57th)
 *        - DirectSound Hardware Audio Engine (dsound.dll 58th, Handle Tag 0x90)
 *        (Milestone 86).
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL. Zero Ring-0 FPU/XMM.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::cab_mpr_xinput_dsound86_baremetal {

class BareMetalM86Engine {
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

    static constexpr size_t MAX_CAB_HANDLES  = 16u;
    static constexpr size_t MAX_MPR_CONNS    = 16u;
    static constexpr size_t MAX_MPR_ENUMS    = 12u;
    static constexpr size_t MAX_XINPUT_USERS = 4u;
    static constexpr size_t MAX_DSOUND_DEVS  = 8u;
    static constexpr size_t MAX_DSOUND_BUFS  = 16u;

    struct CabHandleSlot {
        bool     inUse;
        uint8_t  kind;        // 1=Compressor, 2=Decompressor
        uint16_t reserved;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t algorithm;
        uint32_t blockSize;
        uint32_t level;
    };

    struct MprConnSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t dwType;
        uint32_t dwScope;
        uint32_t dwUsage;
        uint32_t dwFlags;
        char     localName[32];
        char     remoteName[88];
    };

    struct MprEnumSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t dwScope;
        uint32_t dwType;
        uint32_t dwUsage;
        uint32_t cursor;
    };

    struct XInputUserSlot {
        bool     connected;
        uint32_t packetNumber;
        uint16_t buttons;
        uint8_t  leftTrigger;
        uint8_t  rightTrigger;
        int16_t  thumbLX;
        int16_t  thumbLY;
        int16_t  thumbRX;
        int16_t  thumbRY;
        uint16_t leftMotor;
        uint16_t rightMotor;
        uint8_t  batteryType;
        uint8_t  batteryLevel;
    };

    struct DSoundDevSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint64_t coopHwnd;
        uint32_t coopLevel;
    };

    struct DSoundBufSlot {
        bool     inUse;
        uint64_t handle;
        uint64_t devHandle;
        uint32_t ownerPid;
        uint32_t bufferBytes;
        uint32_t sampleRate;
        uint16_t channels;
        uint16_t bitsPerSample;
        uint32_t flags;
        int32_t  volume;        // -10000..0 hundredths dB
        uint32_t playCursor;
        uint32_t writeCursor;
        uint32_t lastChecksum;
        bool     playing;
        bool     looping;
    };

    static BareMetalM86Engine& get() noexcept {
        static BareMetalM86Engine inst;
        return inst;
    }

    // Shared lossless RLE/literal codec (zero allocations, zero FPU/XMM)
    // Format: [4B magic 'M','C','8','6'] [4B LE origLen] [tokens...]
    // Token: bit7=1 -> run of ((tok & 0x7F) + 3) copies of next byte
    //        bit7=0 -> literal run of ((tok & 0x7F) + 1) following bytes
    static uint32_t compressBufferRle(
        const uint8_t* inBuf, uint32_t inLen,
        uint8_t* outBuf, uint32_t outCap,
        uint32_t& outLen
    ) noexcept {
        outLen = 0u;
        if (inLen > 0u && !inBuf) return 87u;

        // Pass 1: compute exact compressed length (and write directly if outBuf fits)
        auto runCodec = [&](uint8_t* dst, uint32_t cap, bool write) noexcept -> uint32_t {
            uint32_t pos = 0u;
            if (write) {
                if (cap < 8u) return 0xFFFFFFFFu;
                dst[0] = 'M'; dst[1] = 'C'; dst[2] = '8'; dst[3] = '6';
                dst[4] = static_cast<uint8_t>(inLen & 0xFFu);
                dst[5] = static_cast<uint8_t>((inLen >> 8) & 0xFFu);
                dst[6] = static_cast<uint8_t>((inLen >> 16) & 0xFFu);
                dst[7] = static_cast<uint8_t>((inLen >> 24) & 0xFFu);
            }
            pos = 8u;
            uint32_t i = 0u;
            while (i < inLen) {
                // Check for a run of >= 3 identical bytes
                uint32_t run = 1u;
                while (i + run < inLen && run < 130u && inBuf[i + run] == inBuf[i]) {
                    ++run;
                }
                if (run >= 3u) {
                    if (write) {
                        if (pos + 2u > cap) return 0xFFFFFFFFu;
                        dst[pos]     = static_cast<uint8_t>(0x80u | (run - 3u));
                        dst[pos + 1] = inBuf[i];
                    }
                    pos += 2u;
                    i += run;
                } else {
                    uint32_t litStart = i;
                    uint32_t litLen = 0u;
                    while (i < inLen && litLen < 128u) {
                        if (i + 2u < inLen && inBuf[i] == inBuf[i + 1] && inBuf[i] == inBuf[i + 2]) {
                            break;
                        }
                        ++i;
                        ++litLen;
                    }
                    if (write) {
                        if (pos + 1u + litLen > cap) return 0xFFFFFFFFu;
                        dst[pos] = static_cast<uint8_t>(litLen - 1u);
                        std::memcpy(dst + pos + 1u, inBuf + litStart, litLen);
                    }
                    pos += 1u + litLen;
                }
            }
            return pos;
        };

        uint32_t need = runCodec(nullptr, 0u, false);
        outLen = need;
        if (!outBuf || outCap < need) return 122u; // ERROR_INSUFFICIENT_BUFFER
        uint32_t written = runCodec(outBuf, outCap, true);
        if (written != need) return 122u;
        return 0u;
    }

    static uint32_t decompressBufferRle(
        const uint8_t* inBuf, uint32_t inLen,
        uint8_t* outBuf, uint32_t outCap,
        uint32_t& outLen
    ) noexcept {
        outLen = 0u;
        if (!inBuf || inLen < 8u) return 87u;
        if (inBuf[0] != 'M' || inBuf[1] != 'C' || inBuf[2] != '8' || inBuf[3] != '6') {
            return 13u; // ERROR_INVALID_DATA
        }
        uint32_t origLen = static_cast<uint32_t>(inBuf[4]) |
                           (static_cast<uint32_t>(inBuf[5]) << 8) |
                           (static_cast<uint32_t>(inBuf[6]) << 16) |
                           (static_cast<uint32_t>(inBuf[7]) << 24);
        outLen = origLen;
        if (origLen == 0u) return 0u;
        if (!outBuf || outCap < origLen) return 122u; // ERROR_INSUFFICIENT_BUFFER

        uint32_t pos = 8u;
        uint32_t outPos = 0u;
        while (pos < inLen && outPos < origLen) {
            uint8_t tok = inBuf[pos++];
            if ((tok & 0x80u) != 0u) {
                uint32_t runLen = static_cast<uint32_t>(tok & 0x7Fu) + 3u;
                if (pos >= inLen || outPos + runLen > origLen) return 13u;
                uint8_t val = inBuf[pos++];
                std::memset(outBuf + outPos, val, runLen);
                outPos += runLen;
            } else {
                uint32_t litLen = static_cast<uint32_t>(tok & 0x7Fu) + 1u;
                if (pos + litLen > inLen || outPos + litLen > origLen) return 13u;
                std::memcpy(outBuf + outPos, inBuf + pos, litLen);
                pos += litLen;
                outPos += litLen;
            }
        }
        if (outPos != origLen) return 13u;
        return 0u;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        if (m_initialized) return;
        std::memset(m_cabs, 0, sizeof(m_cabs));
        std::memset(m_conns, 0, sizeof(m_conns));
        std::memset(m_enums, 0, sizeof(m_enums));
        std::memset(m_xusers, 0, sizeof(m_xusers));
        std::memset(m_dsDevs, 0, sizeof(m_dsDevs));
        std::memset(m_dsBufs, 0, sizeof(m_dsBufs));

        // Slot 0: Virtual Sovereign Gamepad connected by default; Slots 1..3 disconnected
        m_xusers[0].connected    = true;
        m_xusers[0].packetNumber = 1u;
        m_xusers[0].buttons      = 0x1000u; // XINPUT_GAMEPAD_A pressed telemetry seed
        m_xusers[0].leftTrigger  = 64u;
        m_xusers[0].rightTrigger = 128u;
        m_xusers[0].thumbLX      = 12000;
        m_xusers[0].thumbLY      = -4000;
        m_xusers[0].thumbRX      = 8000;
        m_xusers[0].thumbRY      = 2000;
        m_xusers[0].batteryType  = 1u; // BATTERY_TYPE_WIRED
        m_xusers[0].batteryLevel = 3u; // BATTERY_LEVEL_FULL
        m_xinputEnabled          = true;

        m_nextCabId = 1u;
        m_nextMprId = 1u;
        m_nextDsId  = 1u;

        m_cabOpened         = 0u;
        m_cabActive         = 0u;
        m_cabReclaimed      = 0u;
        m_cabCompressOps    = 0u;
        m_cabDecompressOps  = 0u;
        m_cabBytesSaved     = 0u;
        m_mprConnsAdded     = 0u;
        m_mprConnsActive    = 0u;
        m_mprEnumsActive    = 0u;
        m_mprReclaimed      = 0u;
        m_xinputPolls       = 0u;
        m_xinputVibUpdates  = 0u;
        m_dsDevsOpened      = 0u;
        m_dsBufsOpened      = 0u;
        m_dsActive          = 0u;
        m_dsReclaimed       = 0u;
        m_dsPlaysTotal      = 0u;
        m_dsPcmCommitted    = 0u;
        m_apOpsTotal        = 0u;
        m_initialized       = true;
    }

    void noteApOp() noexcept { __atomic_add_fetch(&m_apOpsTotal, 1u, __ATOMIC_RELAXED); }

    // ========================================================================
    // 1. Compression Executive (cabinet.dll 55th, Handle Tag 0x8C000000)
    // ========================================================================

    uint32_t cabCreate(uint32_t pid, bool isDecompressor, uint32_t algorithm, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        uint32_t baseAlg = algorithm & 0x0FFFFFFFu;
        if (baseAlg < 2u || baseAlg > 5u) return 87u; // MSZIP=2, XPRESS=3, XPRESS_HUFF=4, LZMS=5
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_CAB_HANDLES; ++i) {
            if (!m_cabs[i].inUse) {
                auto& s = m_cabs[i];
                s = CabHandleSlot{};
                s.inUse     = true;
                s.kind      = isDecompressor ? 2u : 1u;
                s.handle    = micant::abi::MICA_CAB_HANDLE_TAG |
                              (isDecompressor ? 0x00800000ULL : 0ULL) |
                              static_cast<uint64_t>(m_nextCabId++);
                s.ownerPid  = pid;
                s.algorithm = baseAlg;
                s.blockSize = 65536u;
                s.level     = 1u;
                m_cabOpened++;
                m_cabActive++;
                outHandle = s.handle;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t cabCompress(
        uint32_t pid, uint64_t handle,
        const uint8_t* inBuf, uint32_t inLen,
        uint8_t* outBuf, uint32_t outCap,
        uint32_t& outLen
    ) noexcept {
        outLen = 0u;
        IrqTicketGuard g(m_lock);
        const auto* s = findCabLocked(pid, handle);
        if (!s || s->kind != 1u) return 6u;
        uint32_t st = compressBufferRle(inBuf, inLen, outBuf, outCap, outLen);
        if (st == 0u) {
            m_cabCompressOps++;
            if (inLen > outLen) m_cabBytesSaved += (inLen - outLen);
        }
        return st;
    }

    uint32_t cabDecompress(
        uint32_t pid, uint64_t handle,
        const uint8_t* inBuf, uint32_t inLen,
        uint8_t* outBuf, uint32_t outCap,
        uint32_t& outLen
    ) noexcept {
        outLen = 0u;
        IrqTicketGuard g(m_lock);
        const auto* s = findCabLocked(pid, handle);
        if (!s || s->kind != 2u) return 6u;
        uint32_t st = decompressBufferRle(inBuf, inLen, outBuf, outCap, outLen);
        if (st == 0u) m_cabDecompressOps++;
        return st;
    }

    uint32_t cabReset(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        const auto* s = findCabLocked(pid, handle);
        return s ? 0u : 6u;
    }

    uint32_t cabQueryInfo(uint32_t pid, uint64_t handle, uint32_t infoClass, uint32_t& outVal) noexcept {
        outVal = 0u;
        IrqTicketGuard g(m_lock);
        const auto* s = findCabLocked(pid, handle);
        if (!s) return 6u;
        if (infoClass == 1u) { outVal = s->blockSize; return 0u; } // COMPRESS_INFORMATION_CLASS_BLOCK_SIZE
        if (infoClass == 2u) { outVal = s->level; return 0u; }     // COMPRESS_INFORMATION_CLASS_LEVEL
        return 87u;
    }

    bool cabClose(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_CAB_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_CAB_HANDLES; ++i) {
            if (m_cabs[i].inUse && m_cabs[i].handle == handle && (pid == 4u || m_cabs[i].ownerPid == pid)) {
                m_cabs[i] = CabHandleSlot{};
                if (m_cabActive > 0u) m_cabActive--;
                return true;
            }
        }
        return false;
    }

    // ========================================================================
    // 2. WNet Provider Router (mpr.dll 56th, Handle Tag 0x8E000000)
    // ========================================================================

    uint32_t mprAddConnection(
        uint32_t pid, const char* localName, const char* remoteName,
        uint32_t dwType, uint32_t dwFlags
    ) noexcept {
        if (!remoteName || !remoteName[0]) return 87u;
        IrqTicketGuard g(m_lock);
        if (localName && localName[0]) {
            for (size_t i = 0u; i < MAX_MPR_CONNS; ++i) {
                if (m_conns[i].inUse && m_conns[i].ownerPid == pid &&
                    eqIgnoreCase(m_conns[i].localName, localName)) {
                    return 85u; // ERROR_ALREADY_ASSIGNED
                }
            }
        }
        for (size_t i = 0u; i < MAX_MPR_CONNS; ++i) {
            if (!m_conns[i].inUse) {
                auto& c = m_conns[i];
                c = MprConnSlot{};
                c.inUse    = true;
                c.ownerPid = pid;
                c.dwType   = dwType ? dwType : 1u; // RESOURCETYPE_DISK
                c.dwScope  = 1u; // RESOURCE_CONNECTED
                c.dwUsage  = 1u; // RESOURCEUSAGE_CONNECTABLE
                c.dwFlags  = dwFlags;
                copyAscii(c.localName, localName ? localName : "", sizeof(c.localName));
                copyAscii(c.remoteName, remoteName, sizeof(c.remoteName));
                m_mprConnsAdded++;
                m_mprConnsActive++;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t mprCancelConnection(uint32_t pid, const char* name) noexcept {
        if (!name || !name[0]) return 87u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_MPR_CONNS; ++i) {
            if (m_conns[i].inUse && (pid == 4u || m_conns[i].ownerPid == pid) &&
                (eqIgnoreCase(m_conns[i].localName, name) || eqIgnoreCase(m_conns[i].remoteName, name))) {
                m_conns[i] = MprConnSlot{};
                if (m_mprConnsActive > 0u) m_mprConnsActive--;
                return 0u;
            }
        }
        return 2250u; // ERROR_NOT_CONNECTED
    }

    uint32_t mprGetConnection(uint32_t pid, const char* localName, char* outRemote, size_t outCap) noexcept {
        if (!localName || !localName[0] || !outRemote || outCap == 0u) return 87u;
        outRemote[0] = '\0';
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_MPR_CONNS; ++i) {
            if (m_conns[i].inUse && (pid == 4u || m_conns[i].ownerPid == pid) &&
                eqIgnoreCase(m_conns[i].localName, localName)) {
                copyAscii(outRemote, m_conns[i].remoteName, outCap);
                return 0u;
            }
        }
        return 2250u; // ERROR_NOT_CONNECTED
    }

    uint32_t mprOpenEnum(uint32_t pid, uint32_t dwScope, uint32_t dwType, uint32_t dwUsage, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_MPR_ENUMS; ++i) {
            if (!m_enums[i].inUse) {
                auto& e = m_enums[i];
                e = MprEnumSlot{};
                e.inUse    = true;
                e.handle   = micant::abi::MICA_MPR_HANDLE_TAG | static_cast<uint64_t>(m_nextMprId++);
                e.ownerPid = pid;
                e.dwScope  = dwScope ? dwScope : 1u;
                e.dwType   = dwType;
                e.dwUsage  = dwUsage;
                e.cursor   = 0u;
                m_mprEnumsActive++;
                outHandle = e.handle;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t mprEnumNext(
        uint32_t pid, uint64_t handle,
        char* outLocal, size_t localCap,
        char* outRemote, size_t remoteCap,
        uint32_t& outType, uint32_t& outScope, uint32_t& outUsage
    ) noexcept {
        if (outLocal && localCap) outLocal[0] = '\0';
        if (outRemote && remoteCap) outRemote[0] = '\0';
        outType = outScope = outUsage = 0u;
        IrqTicketGuard g(m_lock);
        auto* e = findMprEnumLocked(pid, handle);
        if (!e) return 6u;
        while (e->cursor < MAX_MPR_CONNS) {
            const auto& c = m_conns[e->cursor++];
            if (!c.inUse) continue;
            if (pid != 4u && c.ownerPid != pid) continue;
            if (e->dwType != 0u && c.dwType != e->dwType) continue;
            if (outLocal && localCap) copyAscii(outLocal, c.localName, localCap);
            if (outRemote && remoteCap) copyAscii(outRemote, c.remoteName, remoteCap);
            outType  = c.dwType;
            outScope = c.dwScope;
            outUsage = c.dwUsage;
            return 0u;
        }
        return 259u; // ERROR_NO_MORE_ITEMS
    }

    bool mprCloseEnum(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_MPR_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_MPR_ENUMS; ++i) {
            if (m_enums[i].inUse && m_enums[i].handle == handle && (pid == 4u || m_enums[i].ownerPid == pid)) {
                m_enums[i] = MprEnumSlot{};
                if (m_mprEnumsActive > 0u) m_mprEnumsActive--;
                return true;
            }
        }
        return false;
    }

    // ========================================================================
    // 3. XInput Gamepad Engine (xinput1_4.dll 57th)
    // ========================================================================

    uint32_t xinputGetState(uint32_t userIdx, uint32_t& outPacket, uint32_t& outBtnTrig, uint64_t& outSticks) noexcept {
        outPacket = 0u; outBtnTrig = 0u; outSticks = 0ULL;
        if (userIdx >= MAX_XINPUT_USERS) return 1167u; // ERROR_DEVICE_NOT_CONNECTED
        IrqTicketGuard g(m_lock);
        auto& u = m_xusers[userIdx];
        if (!u.connected) return 1167u;
        m_xinputPolls++;
        outPacket = u.packetNumber;
        if (m_xinputEnabled) {
            outBtnTrig = static_cast<uint32_t>(u.buttons) |
                         (static_cast<uint32_t>(u.leftTrigger) << 16) |
                         (static_cast<uint32_t>(u.rightTrigger) << 24);
            outSticks  = static_cast<uint64_t>(static_cast<uint16_t>(u.thumbLX)) |
                         (static_cast<uint64_t>(static_cast<uint16_t>(u.thumbLY)) << 16) |
                         (static_cast<uint64_t>(static_cast<uint16_t>(u.thumbRX)) << 32) |
                         (static_cast<uint64_t>(static_cast<uint16_t>(u.thumbRY)) << 48);
        }
        return 0u;
    }

    uint32_t xinputSetState(uint32_t userIdx, uint16_t leftMotor, uint16_t rightMotor) noexcept {
        if (userIdx >= MAX_XINPUT_USERS) return 1167u;
        IrqTicketGuard g(m_lock);
        auto& u = m_xusers[userIdx];
        if (!u.connected) return 1167u;
        u.leftMotor  = m_xinputEnabled ? leftMotor : 0u;
        u.rightMotor = m_xinputEnabled ? rightMotor : 0u;
        u.packetNumber++;
        m_xinputVibUpdates++;
        return 0u;
    }

    uint32_t xinputGetCaps(uint32_t userIdx, uint32_t& outTypeSubFlags, uint32_t& outVibMotors) noexcept {
        outTypeSubFlags = 0u; outVibMotors = 0u;
        if (userIdx >= MAX_XINPUT_USERS) return 1167u;
        IrqTicketGuard g(m_lock);
        const auto& u = m_xusers[userIdx];
        if (!u.connected) return 1167u;
        // type=1 (GAMEPAD), subType=1 (GAMEPAD), flags=0x0004 (FFB_SUPPORTED)
        outTypeSubFlags = 1u | (1u << 8) | (0x0004u << 16);
        outVibMotors    = static_cast<uint32_t>(u.leftMotor) | (static_cast<uint32_t>(u.rightMotor) << 16);
        return 0u;
    }

    uint32_t xinputGetBattery(uint32_t userIdx, uint32_t& outTypeLevel) noexcept {
        outTypeLevel = 0u;
        if (userIdx >= MAX_XINPUT_USERS) return 1167u;
        IrqTicketGuard g(m_lock);
        const auto& u = m_xusers[userIdx];
        if (!u.connected) return 1167u;
        outTypeLevel = static_cast<uint32_t>(u.batteryType) | (static_cast<uint32_t>(u.batteryLevel) << 8);
        return 0u;
    }

    void xinputEnable(bool en) noexcept {
        IrqTicketGuard g(m_lock);
        m_xinputEnabled = en;
        if (!en) {
            for (size_t i = 0u; i < MAX_XINPUT_USERS; ++i) {
                m_xusers[i].leftMotor  = 0u;
                m_xusers[i].rightMotor = 0u;
            }
        }
    }

    // ========================================================================
    // 4. DirectSound Hardware Audio Engine (dsound.dll 58th, Tag 0x90000000)
    // ========================================================================

    uint32_t dsoundCreateDev(uint32_t pid, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DSOUND_DEVS; ++i) {
            if (!m_dsDevs[i].inUse) {
                auto& d = m_dsDevs[i];
                d = DSoundDevSlot{};
                d.inUse     = true;
                d.handle    = micant::abi::MICA_DSOUND_HANDLE_TAG | static_cast<uint64_t>(m_nextDsId++);
                d.ownerPid  = pid;
                d.coopLevel = 1u; // DSSCL_NORMAL
                m_dsDevsOpened++;
                m_dsActive++;
                outHandle = d.handle;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t dsoundSetCoop(uint32_t pid, uint64_t devH, uint64_t hwnd, uint32_t level) noexcept {
        if (level < 1u || level > 4u) return 87u;
        IrqTicketGuard g(m_lock);
        auto* d = findDsDevLocked(pid, devH);
        if (!d) return 6u;
        d->coopHwnd  = hwnd;
        d->coopLevel = level;
        return 0u;
    }

    uint32_t dsoundCreateBuf(
        uint32_t pid, uint64_t devH,
        uint32_t bufferBytes, uint32_t sampleRate,
        uint16_t channels, uint16_t bitsPerSample, uint32_t flags,
        uint64_t& outBufH
    ) noexcept {
        outBufH = 0ULL;
        if (bufferBytes == 0u || bufferBytes > 16u * 1024u * 1024u) return 87u;
        IrqTicketGuard g(m_lock);
        const auto* d = findDsDevLocked(pid, devH);
        if (!d) return 6u;
        for (size_t i = 0u; i < MAX_DSOUND_BUFS; ++i) {
            if (!m_dsBufs[i].inUse) {
                auto& b = m_dsBufs[i];
                b = DSoundBufSlot{};
                b.inUse         = true;
                b.handle        = micant::abi::MICA_DSOUND_HANDLE_TAG | 0x00800000ULL | static_cast<uint64_t>(m_nextDsId++);
                b.devHandle     = devH;
                b.ownerPid      = pid;
                b.bufferBytes   = bufferBytes;
                b.sampleRate    = sampleRate ? sampleRate : 44100u;
                b.channels      = channels ? channels : 2u;
                b.bitsPerSample = bitsPerSample ? bitsPerSample : 16u;
                b.flags         = flags;
                b.volume        = 0; // 0 dB full volume
                m_dsBufsOpened++;
                m_dsActive++;
                outBufH = b.handle;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t dsoundPlay(uint32_t pid, uint64_t bufH, uint32_t flags) noexcept {
        IrqTicketGuard g(m_lock);
        auto* b = findDsBufLocked(pid, bufH);
        if (!b) return 6u;
        b->playing = true;
        b->looping = (flags & 1u) != 0u;
        uint32_t step = (b->bufferBytes >= 256u) ? 128u : 4u;
        b->playCursor  = (b->playCursor + step) % b->bufferBytes;
        b->writeCursor = (b->playCursor + step) % b->bufferBytes;
        m_dsPlaysTotal++;
        return 0u;
    }

    uint32_t dsoundStop(uint32_t pid, uint64_t bufH) noexcept {
        IrqTicketGuard g(m_lock);
        auto* b = findDsBufLocked(pid, bufH);
        if (!b) return 6u;
        b->playing = false;
        return 0u;
    }

    uint32_t dsoundSetVolume(uint32_t pid, uint64_t bufH, int32_t vol) noexcept {
        if (vol < -10000 || vol > 0) return 87u;
        IrqTicketGuard g(m_lock);
        auto* b = findDsBufLocked(pid, bufH);
        if (!b) return 6u;
        b->volume = vol;
        return 0u;
    }

    uint32_t dsoundGetVolume(uint32_t pid, uint64_t bufH, int32_t& outVol) noexcept {
        outVol = 0;
        IrqTicketGuard g(m_lock);
        const auto* b = findDsBufLocked(pid, bufH);
        if (!b) return 6u;
        outVol = b->volume;
        return 0u;
    }

    uint32_t dsoundGetPos(uint32_t pid, uint64_t bufH, uint32_t& outPlay, uint32_t& outWrite, uint32_t& outStatus) noexcept {
        outPlay = outWrite = outStatus = 0u;
        IrqTicketGuard g(m_lock);
        auto* b = findDsBufLocked(pid, bufH);
        if (!b) return 6u;
        if (b->playing && b->bufferBytes > 0u) {
            uint32_t step = (b->bufferBytes >= 256u) ? 64u : 4u;
            b->playCursor  = (b->playCursor + step) % b->bufferBytes;
            b->writeCursor = (b->playCursor + step) % b->bufferBytes;
        }
        outPlay   = b->playCursor;
        outWrite  = b->writeCursor;
        outStatus = (b->playing ? 1u : 0u) | ((b->playing && b->looping) ? 4u : 0u);
        return 0u;
    }

    uint32_t dsoundCommitPcm(uint32_t pid, uint64_t bufH, uint32_t bytesWritten, uint32_t checksum) noexcept {
        IrqTicketGuard g(m_lock);
        auto* b = findDsBufLocked(pid, bufH);
        if (!b) return 6u;
        b->lastChecksum = checksum;
        m_dsPcmCommitted += bytesWritten;
        return 0u;
    }

    bool dsoundCloseHandle(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_DSOUND_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        if ((handle & 0x00800000ULL) != 0ULL) {
            for (size_t i = 0u; i < MAX_DSOUND_BUFS; ++i) {
                if (m_dsBufs[i].inUse && m_dsBufs[i].handle == handle && (pid == 4u || m_dsBufs[i].ownerPid == pid)) {
                    m_dsBufs[i] = DSoundBufSlot{};
                    if (m_dsActive > 0u) m_dsActive--;
                    return true;
                }
            }
            return false;
        }
        for (size_t i = 0u; i < MAX_DSOUND_DEVS; ++i) {
            if (m_dsDevs[i].inUse && m_dsDevs[i].handle == handle && (pid == 4u || m_dsDevs[i].ownerPid == pid)) {
                m_dsDevs[i] = DSoundDevSlot{};
                if (m_dsActive > 0u) m_dsActive--;
                return true;
            }
        }
        return false;
    }

    // ========================================================================
    // 5. Per-PID 4-Point Exit/Crash Auto-Reclamation & Telemetry
    // ========================================================================

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u || pid == 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_CAB_HANDLES; ++i) {
            if (m_cabs[i].inUse && m_cabs[i].ownerPid == pid) {
                m_cabs[i] = CabHandleSlot{};
                if (m_cabActive > 0u) m_cabActive--;
                m_cabReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_MPR_ENUMS; ++i) {
            if (m_enums[i].inUse && m_enums[i].ownerPid == pid) {
                m_enums[i] = MprEnumSlot{};
                if (m_mprEnumsActive > 0u) m_mprEnumsActive--;
                m_mprReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_MPR_CONNS; ++i) {
            if (m_conns[i].inUse && m_conns[i].ownerPid == pid) {
                m_conns[i] = MprConnSlot{};
                if (m_mprConnsActive > 0u) m_mprConnsActive--;
                m_mprReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_DSOUND_BUFS; ++i) {
            if (m_dsBufs[i].inUse && m_dsBufs[i].ownerPid == pid) {
                m_dsBufs[i] = DSoundBufSlot{};
                if (m_dsActive > 0u) m_dsActive--;
                m_dsReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_DSOUND_DEVS; ++i) {
            if (m_dsDevs[i].inUse && m_dsDevs[i].ownerPid == pid) {
                m_dsDevs[i] = DSoundDevSlot{};
                if (m_dsActive > 0u) m_dsActive--;
                m_dsReclaimed++;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaM86Telemetry& out, uint32_t wdkCalls, uint32_t apiSetCnt) const noexcept {
        std::memset(&out, 0, sizeof(out));
        out.magic                   = micant::abi::MICA_M86_MAGIC;
        out.cabHandlesOpened        = m_cabOpened;
        out.cabHandlesActive        = m_cabActive;
        out.cabHandlesReclaimed     = m_cabReclaimed;
        out.cabCompressOps          = m_cabCompressOps;
        out.cabDecompressOps        = m_cabDecompressOps;
        out.cabBytesSaved           = m_cabBytesSaved;
        out.mprConnsAdded           = m_mprConnsAdded;
        out.mprConnsActive          = m_mprConnsActive;
        out.mprEnumsActive          = m_mprEnumsActive;
        out.mprHandlesReclaimed     = m_mprReclaimed;
        out.xinputPolls             = m_xinputPolls;
        out.xinputVibUpdates        = m_xinputVibUpdates;
        out.dsoundDevsOpened        = m_dsDevsOpened;
        out.dsoundBufsOpened        = m_dsBufsOpened;
        out.dsoundHandlesActive     = m_dsActive;
        out.dsoundHandlesReclaimed  = m_dsReclaimed;
        out.dsoundPlaysTotal        = m_dsPlaysTotal;
        out.dsoundPcmBytesCommitted = m_dsPcmCommitted;
        out.apOpsTotal              = __atomic_load_n(&m_apOpsTotal, __ATOMIC_ACQUIRE);
        out.wdkCompSplayCalls       = wdkCalls;
        out.wdkExportCount          = 320u;
        out.knownDllCount           = 58u;
        out.apiSetCount             = apiSetCnt;
    }

private:
    static char toLower(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    static bool eqIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLower(*a) != toLower(*b)) return false;
            ++a; ++b;
        }
        return *a == *b;
    }

    static void copyAscii(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    CabHandleSlot* findCabLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_CAB_HANDLES; ++i) {
            if (m_cabs[i].inUse && m_cabs[i].handle == handle && (pid == 4u || m_cabs[i].ownerPid == pid)) {
                return &m_cabs[i];
            }
        }
        return nullptr;
    }

    MprEnumSlot* findMprEnumLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_MPR_ENUMS; ++i) {
            if (m_enums[i].inUse && m_enums[i].handle == handle && (pid == 4u || m_enums[i].ownerPid == pid)) {
                return &m_enums[i];
            }
        }
        return nullptr;
    }

    DSoundDevSlot* findDsDevLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_DSOUND_DEVS; ++i) {
            if (m_dsDevs[i].inUse && m_dsDevs[i].handle == handle && (pid == 4u || m_dsDevs[i].ownerPid == pid)) {
                return &m_dsDevs[i];
            }
        }
        return nullptr;
    }

    DSoundBufSlot* findDsBufLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_DSOUND_BUFS; ++i) {
            if (m_dsBufs[i].inUse && m_dsBufs[i].handle == handle && (pid == 4u || m_dsBufs[i].ownerPid == pid)) {
                return &m_dsBufs[i];
            }
        }
        return nullptr;
    }

    mutable micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool           m_initialized{false};
    bool           m_xinputEnabled{true};
    CabHandleSlot  m_cabs[MAX_CAB_HANDLES]{};
    MprConnSlot    m_conns[MAX_MPR_CONNS]{};
    MprEnumSlot    m_enums[MAX_MPR_ENUMS]{};
    XInputUserSlot m_xusers[MAX_XINPUT_USERS]{};
    DSoundDevSlot  m_dsDevs[MAX_DSOUND_DEVS]{};
    DSoundBufSlot  m_dsBufs[MAX_DSOUND_BUFS]{};

    uint32_t m_nextCabId{1u};
    uint32_t m_nextMprId{1u};
    uint32_t m_nextDsId{1u};

    uint32_t m_cabOpened{0u};
    uint32_t m_cabActive{0u};
    uint32_t m_cabReclaimed{0u};
    uint32_t m_cabCompressOps{0u};
    uint32_t m_cabDecompressOps{0u};
    uint32_t m_cabBytesSaved{0u};
    uint32_t m_mprConnsAdded{0u};
    uint32_t m_mprConnsActive{0u};
    uint32_t m_mprEnumsActive{0u};
    uint32_t m_mprReclaimed{0u};
    uint32_t m_xinputPolls{0u};
    uint32_t m_xinputVibUpdates{0u};
    uint32_t m_dsDevsOpened{0u};
    uint32_t m_dsBufsOpened{0u};
    uint32_t m_dsActive{0u};
    uint32_t m_dsReclaimed{0u};
    uint32_t m_dsPlaysTotal{0u};
    uint32_t m_dsPcmCommitted{0u};
    uint32_t m_apOpsTotal{0u};
};

} // namespace micant::km::cab_mpr_xinput_dsound86_baremetal
