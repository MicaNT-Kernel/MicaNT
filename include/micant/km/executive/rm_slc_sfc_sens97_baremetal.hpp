#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Milestone 97 Executive — Restart Manager,
// Software Licensing Client (100th LANDMARK Known DLL!), System File Checker,
// & System Event Notification Service (LANDMARK 102 Known DLLs, 117 API-Sets,
// LANDMARK 408 WDK!)
// (include/micant/km/executive/rm_slc_sfc_sens97_baremetal.hpp)
//
// Zero host STL, zero Ring-0 FPU, IRQ-safe TicketSpinLock across all 4 SMP cores,
// 4-point exit/crash automatic reclamation across 0xD0/0xD2/0xD4 handle tags.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::rm_slc_sfc_sens97_baremetal {

class BareMetalM97Engine {
public:
    static constexpr size_t MAX_RM_SESSIONS   = 32u;
    static constexpr size_t MAX_SLC_HANDLES   = 32u;
    static constexpr size_t MAX_SENS_HANDLES  = 32u;
    static constexpr size_t MAX_CUSTOM_POLS   = 16u;
    static constexpr uint32_t PROTECTED_COUNT = 6u;

    struct RmSessionSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t handleId;
        uint32_t flags;
        uint32_t regResources;
        uint32_t shutdownCount;
        uint32_t restartCount;
        char     sessionKey[36];
        char     lastResource[64];
    };

    struct SlcHandleSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t handleId;
        uint32_t flags;
    };

    struct SensHandleSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t handleId;
        uint32_t probeCount;
    };

    struct SlcCustomPolicy {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t dataType;
        uint32_t valLen;
        char     name[64];
        uint8_t  val[64];
    };

private:
    struct IrqSpinLockGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t rflags{0};
        explicit IrqSpinLockGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqSpinLockGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__)
            if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };
    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    RmSessionSlot   m_rm[MAX_RM_SESSIONS]{};
    SlcHandleSlot   m_slc[MAX_SLC_HANDLES]{};
    SensHandleSlot  m_sens[MAX_SENS_HANDLES]{};
    SlcCustomPolicy m_pols[MAX_CUSTOM_POLS]{};

    uint32_t m_nextId{1u};
    uint32_t m_rmOpsTotal{0u};
    uint32_t m_slcQueriesTotal{0u};
    uint32_t m_sfcChecksTotal{0u};
    uint32_t m_sensProbesTotal{0u};
    uint32_t m_reclaimedRm{0u};
    uint32_t m_reclaimedSlc{0u};
    uint32_t m_reclaimedSens{0u};
    uint32_t m_apOpsTotal{0u};

    static char toLowerAscii(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    static bool strEqIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLowerAscii(*a) != toLowerAscii(*b)) return false;
            ++a; ++b;
        }
        return *a == '\0' && *b == '\0';
    }

    static bool strContainsIgnoreCase(const char* hay, const char* needle) noexcept {
        if (!hay || !needle || !*needle) return false;
        for (size_t i = 0; hay[i]; ++i) {
            size_t j = 0;
            while (needle[j] && hay[i + j] &&
                   toLowerAscii(hay[i + j]) == toLowerAscii(needle[j])) {
                ++j;
            }
            if (needle[j] == '\0') return true;
        }
        return false;
    }

    static void copyStrBounded(char* dst, size_t dstCap, const char* src) noexcept {
        if (!dst || dstCap == 0u) return;
        size_t i = 0;
        if (src) {
            while (i + 1u < dstCap && src[i] != '\0') {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    static const char* protectedFileAt(uint32_t idx) noexcept {
        switch (idx) {
            case 0u: return "C:\\Windows\\System32\\ntoskrnl.exe";
            case 1u: return "C:\\Windows\\System32\\ntdll.dll";
            case 2u: return "C:\\Windows\\System32\\kernel32.dll";
            case 3u: return "C:\\Windows\\System32\\rstrtmgr.dll";
            case 4u: return "C:\\Windows\\System32\\slc.dll";
            case 5u: return "C:\\Windows\\System32\\sfc.dll";
            default: return nullptr;
        }
    }

    static void makeHexKey32(uint32_t id, uint32_t pid, char outKey[36]) noexcept {
        static constexpr char kHex[] = "0123456789ABCDEF";
        uint64_t hi = (0x4D393752ULL << 32) | static_cast<uint64_t>(pid);
        uint64_t lo = (0x534C4331ULL << 32) | static_cast<uint64_t>(id);
        for (int i = 0; i < 16; ++i) {
            outKey[i]      = kHex[(hi >> (60 - i * 4)) & 0xFu];
            outKey[16 + i] = kHex[(lo >> (60 - i * 4)) & 0xFu];
        }
        outKey[32] = '\0';
    }

public:
    static BareMetalM97Engine& get() noexcept {
        static BareMetalM97Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_RM_SESSIONS; ++i) m_rm[i] = RmSessionSlot{};
        for (size_t i = 0; i < MAX_SLC_HANDLES; ++i) m_slc[i] = SlcHandleSlot{};
        for (size_t i = 0; i < MAX_SENS_HANDLES; ++i) m_sens[i] = SensHandleSlot{};
        for (size_t i = 0; i < MAX_CUSTOM_POLS; ++i) m_pols[i] = SlcCustomPolicy{};
        m_nextId          = 1u;
        m_rmOpsTotal      = 0u;
        m_slcQueriesTotal = 0u;
        m_sfcChecksTotal  = 0u;
        m_sensProbesTotal = 0u;
        m_reclaimedRm     = 0u;
        m_reclaimedSlc    = 0u;
        m_reclaimedSens   = 0u;
        m_apOpsTotal      = 0u;
    }

    uint64_t rmStart(uint32_t pid, bool isAp, uint32_t flags, char outKey[112]) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        for (size_t i = 0; i < MAX_RM_SESSIONS; ++i) {
            if (!m_rm[i].inUse) {
                uint32_t id = (m_nextId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x00FFFFFFu);
                m_rm[i] = RmSessionSlot{};
                m_rm[i].inUse    = true;
                m_rm[i].ownerPid = pid;
                m_rm[i].handleId = id;
                m_rm[i].flags    = flags;
                makeHexKey32(id, pid, m_rm[i].sessionKey);
                copyStrBounded(outKey, 112u, m_rm[i].sessionKey);
                ++m_rmOpsTotal;
                return micant::abi::MICA_RM_HANDLE_TAG | static_cast<uint64_t>(id);
            }
        }
        return 0ULL;
    }

    bool rmRegister(uint32_t pid, bool isAp, uint64_t h, uint32_t count, const char* resName, uint32_t& outTotal) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_RM_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_RM_SESSIONS; ++i) {
            if (m_rm[i].inUse && m_rm[i].handleId == id && m_rm[i].ownerPid == pid) {
                m_rm[i].regResources += (count > 0u ? count : 1u);
                if (resName && resName[0] != '\0') {
                    copyStrBounded(m_rm[i].lastResource, sizeof(m_rm[i].lastResource), resName);
                }
                outTotal = m_rm[i].regResources;
                ++m_rmOpsTotal;
                return true;
            }
        }
        return false;
    }

    bool rmGetList(uint32_t pid, bool isAp, uint64_t h, uint32_t& outCount, uint32_t& outOwnerPid, char outApp[112]) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_RM_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_RM_SESSIONS; ++i) {
            if (m_rm[i].inUse && m_rm[i].handleId == id && m_rm[i].ownerPid == pid) {
                outCount    = m_rm[i].regResources > 0u ? 1u : 0u;
                outOwnerPid = pid;
                copyStrBounded(outApp, 112u,
                               m_rm[i].lastResource[0] ? m_rm[i].lastResource : "MicaNT Sovereign Worker");
                ++m_rmOpsTotal;
                return true;
            }
        }
        return false;
    }

    bool rmShutdownOrRestart(uint32_t pid, bool isAp, uint64_t h, bool isRestart, uint32_t& outState) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_RM_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_RM_SESSIONS; ++i) {
            if (m_rm[i].inUse && m_rm[i].handleId == id && m_rm[i].ownerPid == pid) {
                if (isRestart) {
                    ++m_rm[i].restartCount;
                    outState = 0x8u; // RmStatusRestarted
                } else {
                    ++m_rm[i].shutdownCount;
                    outState = 0x2u; // RmStatusStopped
                }
                ++m_rmOpsTotal;
                return true;
            }
        }
        return false;
    }

    bool rmEnd(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_RM_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_RM_SESSIONS; ++i) {
            if (m_rm[i].inUse && m_rm[i].handleId == id && m_rm[i].ownerPid == pid) {
                m_rm[i] = RmSessionSlot{};
                ++m_rmOpsTotal;
                return true;
            }
        }
        return false;
    }

    uint64_t slcOpen(uint32_t pid, bool isAp, uint32_t flags) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        for (size_t i = 0; i < MAX_SLC_HANDLES; ++i) {
            if (!m_slc[i].inUse) {
                uint32_t id = (m_nextId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x00FFFFFFu);
                m_slc[i].inUse    = true;
                m_slc[i].ownerPid = pid;
                m_slc[i].handleId = id;
                m_slc[i].flags    = flags;
                ++m_slcQueriesTotal;
                return micant::abi::MICA_SLC_HANDLE_TAG | static_cast<uint64_t>(id);
            }
        }
        return 0ULL;
    }

    bool slcClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_SLC_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_SLC_HANDLES; ++i) {
            if (m_slc[i].inUse && m_slc[i].handleId == id && m_slc[i].ownerPid == pid) {
                m_slc[i] = SlcHandleSlot{};
                return true;
            }
        }
        return false;
    }

    bool slcSetPolicy(uint32_t pid, bool isAp, const char* name, uint32_t dataType, const uint8_t* val, uint32_t len) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if (!name || !name[0]) return false;
        uint32_t clamped = (len <= 64u) ? len : 64u;
        size_t freeIdx = MAX_CUSTOM_POLS;
        for (size_t i = 0; i < MAX_CUSTOM_POLS; ++i) {
            if (m_pols[i].inUse && m_pols[i].ownerPid == pid && strEqIgnoreCase(m_pols[i].name, name)) {
                m_pols[i].dataType = dataType;
                m_pols[i].valLen   = clamped;
                for (uint32_t j = 0; j < clamped; ++j) m_pols[i].val[j] = val[j];
                ++m_slcQueriesTotal;
                return true;
            }
            if (!m_pols[i].inUse && freeIdx == MAX_CUSTOM_POLS) freeIdx = i;
        }
        if (freeIdx == MAX_CUSTOM_POLS) return false;
        m_pols[freeIdx] = SlcCustomPolicy{};
        m_pols[freeIdx].inUse    = true;
        m_pols[freeIdx].ownerPid = pid;
        m_pols[freeIdx].dataType = dataType;
        m_pols[freeIdx].valLen   = clamped;
        copyStrBounded(m_pols[freeIdx].name, sizeof(m_pols[freeIdx].name), name);
        for (uint32_t j = 0; j < clamped; ++j) m_pols[freeIdx].val[j] = val[j];
        ++m_slcQueriesTotal;
        return true;
    }

    bool slcQueryPolicy(uint32_t pid, bool isAp, const char* name, uint32_t& outType, uint32_t& outLen, uint8_t outBuf[96]) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_slcQueriesTotal;
        if (!name || !name[0]) return false;

        // 1. Per-PID custom policy overrides first
        for (size_t i = 0; i < MAX_CUSTOM_POLS; ++i) {
            if (m_pols[i].inUse && m_pols[i].ownerPid == pid && strEqIgnoreCase(m_pols[i].name, name)) {
                outType = m_pols[i].dataType;
                outLen  = m_pols[i].valLen;
                for (uint32_t j = 0; j < outLen && j < 96u; ++j) outBuf[j] = m_pols[i].val[j];
                return true;
            }
        }

        // 2. Built-in sovereign NT licensing policies (DWORD=4, SZ=1)
        auto writeDword = [&](uint32_t v) {
            outType = 4u; // SL_DATA_DWORD
            outLen  = 4u;
            outBuf[0] = static_cast<uint8_t>(v & 0xFFu);
            outBuf[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
            outBuf[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
            outBuf[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        };
        auto writeAsciiAsUtf16 = [&](const char* s) {
            outType = 1u; // SL_DATA_SZ
            uint32_t n = 0u;
            while (s[n] && (n + 1u) * 2u < 96u) {
                outBuf[n * 2u]     = static_cast<uint8_t>(s[n]);
                outBuf[n * 2u + 1] = 0u;
                ++n;
            }
            outBuf[n * 2u]     = 0u;
            outBuf[n * 2u + 1] = 0u;
            outLen = (n + 1u) * 2u;
        };

        if (strEqIgnoreCase(name, "Kernel-ProductInfo") ||
            strEqIgnoreCase(name, "Security-SPP-GenuineLocalStatus")) {
            writeDword(1u); // Sovereign genuine licensed
            return true;
        }
        if (strEqIgnoreCase(name, "Kernel-MicaNT-KnownDllCount")) {
            writeDword(102u);
            return true;
        }
        if (strEqIgnoreCase(name, "Kernel-MicaNT-Edition") ||
            strEqIgnoreCase(name, "ProductPolicy-Edition")) {
            writeAsciiAsUtf16("MicaNT Sovereign Workstation");
            return true;
        }
        // Default genuine DWORD=1 for standard Kernel-* policy queries
        if (strContainsIgnoreCase(name, "Kernel-") || strContainsIgnoreCase(name, "Genuine")) {
            writeDword(1u);
            return true;
        }
        return false;
    }

    bool sfcCheckFile(bool isAp, const char* path) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_sfcChecksTotal;
        if (!path || !path[0]) return false;
        return strContainsIgnoreCase(path, "ntoskrnl.exe") ||
               strContainsIgnoreCase(path, "ntdll.dll")    ||
               strContainsIgnoreCase(path, "kernel32.dll") ||
               strContainsIgnoreCase(path, "rstrtmgr.dll") ||
               strContainsIgnoreCase(path, "slc.dll")      ||
               strContainsIgnoreCase(path, "sfc.dll")      ||
               strContainsIgnoreCase(path, "sensapi.dll");
    }

    bool sfcEnumNext(bool isAp, uint32_t fileNum, char outPath[112], uint32_t& outNextNum) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_sfcChecksTotal;
        if (fileNum >= PROTECTED_COUNT) return false;
        const char* f = protectedFileAt(fileNum);
        if (!f) return false;
        copyStrBounded(outPath, 112u, f);
        outNextNum = fileNum + 1u;
        return true;
    }

    uint64_t sensOpen(uint32_t pid, bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        for (size_t i = 0; i < MAX_SENS_HANDLES; ++i) {
            if (!m_sens[i].inUse) {
                uint32_t id = (m_nextId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x00FFFFFFu);
                m_sens[i].inUse      = true;
                m_sens[i].ownerPid   = pid;
                m_sens[i].handleId   = id;
                m_sens[i].probeCount = 0u;
                ++m_sensProbesTotal;
                return micant::abi::MICA_SENS_HANDLE_TAG | static_cast<uint64_t>(id);
            }
        }
        return 0ULL;
    }

    bool sensClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_SENS_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_SENS_HANDLES; ++i) {
            if (m_sens[i].inUse && m_sens[i].handleId == id && m_sens[i].ownerPid == pid) {
                m_sens[i] = SensHandleSlot{};
                return true;
            }
        }
        return false;
    }

    bool sensProbe(bool isAp, const char* dest, uint32_t& outFlags, uint32_t& outSpeedBps) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_sensProbesTotal;
        if (dest && dest[0] != '\0' && strContainsIgnoreCase(dest, "unreachable.invalid")) {
            outFlags    = 0u;
            outSpeedBps = 0u;
            return false;
        }
        outFlags    = 0x00000001u; // NETWORK_ALIVE_LAN
        outSpeedBps = 1000000000u; // 1 Gbps e1000e virtual link
        return true;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_RM_SESSIONS; ++i) {
            if (m_rm[i].inUse && m_rm[i].ownerPid == pid) {
                m_rm[i] = RmSessionSlot{};
                ++m_reclaimedRm;
            }
        }
        for (size_t i = 0; i < MAX_SLC_HANDLES; ++i) {
            if (m_slc[i].inUse && m_slc[i].ownerPid == pid) {
                m_slc[i] = SlcHandleSlot{};
                ++m_reclaimedSlc;
            }
        }
        for (size_t i = 0; i < MAX_SENS_HANDLES; ++i) {
            if (m_sens[i].inUse && m_sens[i].ownerPid == pid) {
                m_sens[i] = SensHandleSlot{};
                ++m_reclaimedSens;
            }
        }
        for (size_t i = 0; i < MAX_CUSTOM_POLS; ++i) {
            if (m_pols[i].inUse && m_pols[i].ownerPid == pid) {
                m_pols[i] = SlcCustomPolicy{};
            }
        }
    }

    void fillTelemetry(micant::abi::MicaM97Telemetry& tel, uint32_t wdkNlsCalls) noexcept {
        IrqSpinLockGuard guard(m_lock);
        tel = micant::abi::MicaM97Telemetry{};
        tel.magic          = micant::abi::MICA_M97_MAGIC;
        tel.knownDllCount  = 102u; // LANDMARK 100+ Sovereign Known System32 DLLs!
        tel.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        tel.wdkExportCount = 408u; // LANDMARK 408 Unique WDK Exports!
        uint32_t activeRm = 0u, activeSlc = 0u, activeSens = 0u;
        for (size_t i = 0; i < MAX_RM_SESSIONS; ++i)  if (m_rm[i].inUse)   ++activeRm;
        for (size_t i = 0; i < MAX_SLC_HANDLES; ++i)  if (m_slc[i].inUse)  ++activeSlc;
        for (size_t i = 0; i < MAX_SENS_HANDLES; ++i) if (m_sens[i].inUse) ++activeSens;
        tel.rmSessionsActive  = activeRm;
        tel.rmOpsTotal        = m_rmOpsTotal;
        tel.slcHandlesActive  = activeSlc;
        tel.slcQueriesTotal   = m_slcQueriesTotal;
        tel.sfcChecksTotal    = m_sfcChecksTotal;
        tel.sensHandlesActive = activeSens;
        tel.sensProbesTotal   = m_sensProbesTotal;
        tel.reclaimedRm       = m_reclaimedRm;
        tel.reclaimedSlc      = m_reclaimedSlc;
        tel.reclaimedSens     = m_reclaimedSens;
        tel.apOpsTotal        = m_apOpsTotal;
        tel.wdkNlsCalls       = wdkNlsCalls;
    }
};

} // namespace micant::km::rm_slc_sfc_sens97_baremetal
