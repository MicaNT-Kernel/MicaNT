#pragma once
// ============================================================================
// MicaNT: Bare-Metal Ring-0 RAS/VPN + Unicode Norm/IDNA + WCS/ICC Color +
//         Native Virtual Hard Disk (VHD/VHDX) Executive Engine (Milestone 90)
// (include/micant/km/executive/ras_norm_cms_vhd90_baremetal.hpp)
//
// Zero host STL, zero Ring-0 FPU/XMM, IRQ-ticket-spinlocked across 4 SMP cores,
// with 4-point exit/crash auto-reclamation across 0xA4 / 0xA6 / 0xA8 tags.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::ras_norm_cms_vhd90_baremetal {

class BareMetalM90Engine {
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
    static constexpr size_t MAX_RAS_CONNS   = 32;
    static constexpr size_t MAX_CMS_HANDLES = 48;
    static constexpr size_t MAX_VHD_HANDLES = 32;

    struct RasConnSlot {
        bool     active;
        uint32_t ownerPid;
        uint64_t handle;
        char     entryName[64];
        char     deviceType[24];
        char     deviceName[64];
    };

    struct CmsHandleSlot {
        bool     active;
        bool     isTransform;
        uint32_t ownerPid;
        uint64_t handle;
        uint32_t csType;
        char     profileName[80];
    };

    struct VhdSlot {
        bool     active;
        bool     attached;
        uint32_t ownerPid;
        uint32_t deviceType; // 2=VHD, 3=VHDX
        uint32_t blockSize;
        uint32_t sectorSize;
        uint32_t diskNumber;
        uint64_t handle;
        uint64_t virtualSize;
        uint64_t physicalSize;
        uint8_t  guid[16];
        char     path[104];
    };

    static BareMetalM90Engine& get() noexcept {
        static BareMetalM90Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard guard(m_lock);
        if (m_initialized) return;
        for (size_t i = 0; i < MAX_RAS_CONNS; ++i) m_ras[i] = RasConnSlot{};
        for (size_t i = 0; i < MAX_CMS_HANDLES; ++i) m_cms[i] = CmsHandleSlot{};
        for (size_t i = 0; i < MAX_VHD_HANDLES; ++i) m_vhd[i] = VhdSlot{};
        m_nextRasSeq = 1u;
        m_nextCmsSeq = 1u;
        m_nextVhdSeq = 1u;
        m_nextDiskNum = 2u;
        m_initialized = true;
    }

    static void copyCstr(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src) {
            while (i + 1 < cap && src[i] != '\0') { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static bool eqNoCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a - 'A' + 'a') : *a;
            char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b - 'A' + 'a') : *b;
            if (ca != cb) return false;
            ++a; ++b;
        }
        return *a == '\0' && *b == '\0';
    }

    static uint32_t cstrLen(const char* s) noexcept {
        uint32_t n = 0;
        while (s && s[n] != '\0') ++n;
        return n;
    }

    static void writeU32Dec(char* dst, size_t cap, uint32_t val) noexcept {
        if (!dst || cap < 2) return;
        char rev[16]{};
        size_t n = 0;
        do { rev[n++] = static_cast<char>('0' + (val % 10u)); val /= 10u; } while (val && n < 15);
        size_t o = 0;
        while (n > 0 && o + 1 < cap) dst[o++] = rev[--n];
        dst[o] = '\0';
    }

    // ---- RAS (0xA4) ----
    uint32_t rasEnumEntries(char* outBuf, uint32_t outCap, uint32_t& outLen, uint32_t& outCount) noexcept {
        IrqTicketGuard guard(m_lock);
        static constexpr const char* kEntries[2] = { "MicaNT-VPN", "MicaNT-CorpDial" };
        outCount = 2u;
        uint32_t pos = 0u;
        for (uint32_t i = 0; i < 2u; ++i) {
            uint32_t l = cstrLen(kEntries[i]);
            if (outBuf && pos + l + 1u < outCap) {
                for (uint32_t j = 0; j < l; ++j) outBuf[pos++] = kEntries[i][j];
                outBuf[pos++] = '\0';
            } else {
                pos += l + 1u;
            }
        }
        if (outBuf && pos < outCap) outBuf[pos++] = '\0';
        else ++pos;
        outLen = pos;
        return 0u;
    }

    uint32_t rasDial(uint32_t pid, const char* entryName, uint64_t& outHandle) noexcept {
        IrqTicketGuard guard(m_lock);
        outHandle = 0ULL;
        const char* ename = (entryName && entryName[0]) ? entryName : "MicaNT-VPN";
        for (size_t i = 0; i < MAX_RAS_CONNS; ++i) {
            if (!m_ras[i].active) {
                uint32_t seq = m_nextRasSeq++;
                uint64_t h = micant::abi::MICA_RAS_HANDLE_TAG |
                             ((static_cast<uint64_t>(seq & 0xFFFFu)) << 8) |
                             static_cast<uint64_t>(i & 0xFFu);
                m_ras[i].active = true;
                m_ras[i].ownerPid = pid;
                m_ras[i].handle = h;
                copyCstr(m_ras[i].entryName, sizeof(m_ras[i].entryName), ename);
                copyCstr(m_ras[i].deviceType, sizeof(m_ras[i].deviceType), "vpn");
                copyCstr(m_ras[i].deviceName, sizeof(m_ras[i].deviceName), "MicaNT WAN Miniport (IKEv2)");
                ++m_rasConnsOpened;
                ++m_rasConnsActive;
                outHandle = h;
                return 0u;
            }
        }
        return 8u; // ERROR_NOT_ENOUGH_MEMORY
    }

    bool rasHangUp(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard guard(m_lock);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_RAS_HANDLE_TAG) return false;
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if (idx >= MAX_RAS_CONNS) return false;
        auto& s = m_ras[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return false;
        s.active = false;
        if (m_rasConnsActive > 0u) --m_rasConnsActive;
        return true;
    }

    uint32_t rasGetStatus(uint32_t pid, uint64_t handle, char* outType, size_t typeCap,
                          char* outDev, size_t devCap, uint32_t& outState) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_RAS_HANDLE_TAG || idx >= MAX_RAS_CONNS) return 6u;
        auto& s = m_ras[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return 6u;
        outState = 8192u; // RASCS_Connected
        copyCstr(outType, typeCap, s.deviceType);
        copyCstr(outDev, devCap, s.deviceName);
        return 0u;
    }

    uint32_t rasEnumConns(uint32_t pid, uint64_t* outHandles, uint32_t maxHandles,
                          char* firstEntry, size_t firstCap, uint32_t& outCount) noexcept {
        IrqTicketGuard guard(m_lock);
        outCount = 0u;
        if (firstEntry && firstCap) firstEntry[0] = '\0';
        for (size_t i = 0; i < MAX_RAS_CONNS; ++i) {
            if (m_ras[i].active && m_ras[i].ownerPid == pid) {
                if (outHandles && outCount < maxHandles) outHandles[outCount] = m_ras[i].handle;
                if (outCount == 0u && firstEntry) copyCstr(firstEntry, firstCap, m_ras[i].entryName);
                ++outCount;
            }
        }
        return 0u;
    }

    // ---- NORMALIZ ----
    void noteNormOp(bool isIdn) noexcept {
        IrqTicketGuard guard(m_lock);
        ++m_normOpsTotal;
        if (isIdn) ++m_idnConversionsTotal;
    }

    // ---- MSCMS (0xA6) ----
    uint32_t cmsOpenProfile(uint32_t pid, const char* name, uint32_t csType, uint64_t& outHandle) noexcept {
        IrqTicketGuard guard(m_lock);
        outHandle = 0ULL;
        for (size_t i = 0; i < MAX_CMS_HANDLES; ++i) {
            if (!m_cms[i].active) {
                uint32_t seq = m_nextCmsSeq++;
                uint64_t h = micant::abi::MICA_CMS_HANDLE_TAG |
                             ((static_cast<uint64_t>(seq & 0x0FFFu)) << 8) |
                             static_cast<uint64_t>(i & 0xFFu);
                m_cms[i].active = true;
                m_cms[i].isTransform = false;
                m_cms[i].ownerPid = pid;
                m_cms[i].handle = h;
                m_cms[i].csType = csType ? csType : 0x73524742u; // LCS_sRGB
                copyCstr(m_cms[i].profileName, sizeof(m_cms[i].profileName),
                         (name && name[0]) ? name : "sRGB Color Space Profile.icm");
                ++m_cmsProfilesOpened;
                ++m_cmsProfilesActive;
                outHandle = h;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t cmsCreateTransform(uint32_t pid, uint64_t destProfile, uint32_t intent, uint64_t& outHandle) noexcept {
        IrqTicketGuard guard(m_lock);
        outHandle = 0ULL;
        if (destProfile != 0ULL) {
            size_t pidx = static_cast<size_t>(destProfile & 0xFFu);
            if ((destProfile & 0xFF100000ULL) != micant::abi::MICA_CMS_HANDLE_TAG ||
                pidx >= MAX_CMS_HANDLES || !m_cms[pidx].active ||
                m_cms[pidx].handle != destProfile || m_cms[pidx].ownerPid != pid) {
                return 6u;
            }
        }
        for (size_t i = 0; i < MAX_CMS_HANDLES; ++i) {
            if (!m_cms[i].active) {
                uint32_t seq = m_nextCmsSeq++;
                uint64_t h = micant::abi::MICA_CMS_HANDLE_TAG | 0x00100000ULL |
                             ((static_cast<uint64_t>(seq & 0x0FFFu)) << 8) |
                             static_cast<uint64_t>(i & 0xFFu);
                m_cms[i].active = true;
                m_cms[i].isTransform = true;
                m_cms[i].ownerPid = pid;
                m_cms[i].handle = h;
                m_cms[i].csType = intent;
                copyCstr(m_cms[i].profileName, sizeof(m_cms[i].profileName), "sRGB->MicaNT-Display");
                ++m_cmsXformsOpened;
                ++m_cmsXformsActive;
                outHandle = h;
                return 0u;
            }
        }
        return 8u;
    }

    bool cmsCloseHandle(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard guard(m_lock);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_CMS_HANDLE_TAG) return false;
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if (idx >= MAX_CMS_HANDLES) return false;
        auto& s = m_cms[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return false;
        bool wasXform = s.isTransform;
        s.active = false;
        if (wasXform) { if (m_cmsXformsActive > 0u) --m_cmsXformsActive; }
        else          { if (m_cmsProfilesActive > 0u) --m_cmsProfilesActive; }
        return true;
    }

    bool cmsIsProfileValid(uint32_t pid, uint64_t handle, uint32_t& outCsType) noexcept {
        IrqTicketGuard guard(m_lock);
        outCsType = 0u;
        if ((handle & 0xFF100000ULL) != micant::abi::MICA_CMS_HANDLE_TAG) return false;
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if (idx >= MAX_CMS_HANDLES) return false;
        auto& s = m_cms[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return false;
        outCsType = s.csType;
        return true;
    }

    uint32_t cmsNoteTranslate(uint32_t pid, uint64_t xformHandle, uint32_t colorCount) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(xformHandle & 0xFFu);
        if ((xformHandle & 0xFF100000ULL) != (micant::abi::MICA_CMS_HANDLE_TAG | 0x00100000ULL) ||
            idx >= MAX_CMS_HANDLES || !m_cms[idx].active ||
            m_cms[idx].handle != xformHandle || m_cms[idx].ownerPid != pid) {
            return 6u;
        }
        m_cmsColorsTranslated += colorCount;
        return 0u;
    }

    // ---- VIRTDISK (0xA8) ----
    uint32_t vhdCreateOrOpen(uint32_t pid, bool isCreate, uint32_t devType, const char* path,
                             uint64_t maxSize, uint32_t blockSize, uint32_t sectorSize,
                             uint64_t& outHandle) noexcept {
        IrqTicketGuard guard(m_lock);
        outHandle = 0ULL;
        const char* p = (path && path[0]) ? path : "C:\\Temp\\micant_disk.vhdx";
        if (devType != 2u && devType != 3u) devType = 3u; // Default VHDX
        if (sectorSize != 512u && sectorSize != 4096u) sectorSize = (devType == 3u) ? 4096u : 512u;
        if (blockSize == 0u) blockSize = (devType == 3u) ? (32u * 1024u * 1024u) : (2u * 1024u * 1024u);
        if (maxSize == 0ULL) maxSize = 64ULL * 1024ULL * 1024ULL;

        // If opening existing path, inherit its geometry & GUID if found
        uint64_t inheritedVirt = maxSize;
        uint64_t inheritedPhys = (devType == 3u) ? (4ULL * 1024ULL * 1024ULL) : (2ULL * 1024ULL * 1024ULL);
        uint32_t inheritedBlk = blockSize;
        uint32_t inheritedSec = sectorSize;
        uint8_t  inheritedGuid[16]{};
        bool     foundExisting = false;
        if (!isCreate) {
            for (size_t i = 0; i < MAX_VHD_HANDLES; ++i) {
                if (m_vhd[i].active && eqNoCase(m_vhd[i].path, p)) {
                    inheritedVirt = m_vhd[i].virtualSize;
                    inheritedPhys = m_vhd[i].physicalSize;
                    inheritedBlk  = m_vhd[i].blockSize;
                    inheritedSec  = m_vhd[i].sectorSize;
                    for (int g = 0; g < 16; ++g) inheritedGuid[g] = m_vhd[i].guid[g];
                    foundExisting = true;
                    break;
                }
            }
        }

        for (size_t i = 0; i < MAX_VHD_HANDLES; ++i) {
            if (!m_vhd[i].active) {
                uint32_t seq = m_nextVhdSeq++;
                uint64_t h = micant::abi::MICA_VHD_HANDLE_TAG |
                             ((static_cast<uint64_t>(seq & 0xFFFFu)) << 8) |
                             static_cast<uint64_t>(i & 0xFFu);
                auto& s = m_vhd[i];
                s.active = true;
                s.attached = false;
                s.ownerPid = pid;
                s.deviceType = devType;
                s.blockSize = inheritedBlk;
                s.sectorSize = inheritedSec;
                s.diskNumber = 0u;
                s.handle = h;
                s.virtualSize = inheritedVirt;
                s.physicalSize = inheritedPhys;
                copyCstr(s.path, sizeof(s.path), p);
                if (foundExisting) {
                    for (int g = 0; g < 16; ++g) s.guid[g] = inheritedGuid[g];
                } else {
                    uint64_t seed = 0x4D49434156484400ULL ^ (static_cast<uint64_t>(seq) * 0x9E3779B97F4A7C15ULL) ^ pid;
                    for (int g = 0; g < 16; ++g) {
                        seed ^= seed >> 12; seed ^= seed << 25; seed ^= seed >> 27;
                        s.guid[g] = static_cast<uint8_t>((seed * 0x2545F4914F6CDD1DULL) >> 56);
                    }
                    s.guid[6] = static_cast<uint8_t>((s.guid[6] & 0x0Fu) | 0x40u); // UUID v4
                    s.guid[8] = static_cast<uint8_t>((s.guid[8] & 0x3Fu) | 0x80u);
                }
                ++m_vhdHandlesOpened;
                ++m_vhdHandlesActive;
                outHandle = h;
                return 0u;
            }
        }
        return 8u;
    }

    bool vhdClose(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard guard(m_lock);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_VHD_HANDLE_TAG) return false;
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if (idx >= MAX_VHD_HANDLES) return false;
        auto& s = m_vhd[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return false;
        if (s.attached && m_vhdAttachedCount > 0u) --m_vhdAttachedCount;
        s.active = false;
        s.attached = false;
        if (m_vhdHandlesActive > 0u) --m_vhdHandlesActive;
        return true;
    }

    uint32_t vhdAttach(uint32_t pid, uint64_t handle, uint32_t& outDiskNum) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_VHD_HANDLE_TAG || idx >= MAX_VHD_HANDLES) return 6u;
        auto& s = m_vhd[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return 6u;
        if (!s.attached) {
            s.attached = true;
            s.diskNumber = m_nextDiskNum++;
            ++m_vhdAttachedCount;
        }
        outDiskNum = s.diskNumber;
        return 0u;
    }

    uint32_t vhdDetach(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_VHD_HANDLE_TAG || idx >= MAX_VHD_HANDLES) return 6u;
        auto& s = m_vhd[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return 6u;
        if (!s.attached) return 21u; // ERROR_NOT_READY
        s.attached = false;
        if (m_vhdAttachedCount > 0u) --m_vhdAttachedCount;
        return 0u;
    }

    uint32_t vhdGetInfo(uint32_t pid, uint64_t handle, uint64_t& virtSz, uint64_t& physSz,
                        uint32_t& blkSz, uint32_t& secSz, uint8_t outGuid[16]) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_VHD_HANDLE_TAG || idx >= MAX_VHD_HANDLES) return 6u;
        auto& s = m_vhd[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return 6u;
        virtSz = s.virtualSize;
        physSz = s.physicalSize;
        blkSz  = s.blockSize;
        secSz  = s.sectorSize;
        if (outGuid) { for (int g = 0; g < 16; ++g) outGuid[g] = s.guid[g]; }
        return 0u;
    }

    uint32_t vhdSetInfo(uint32_t pid, uint64_t handle, uint32_t secSz, const uint8_t* newGuid) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_VHD_HANDLE_TAG || idx >= MAX_VHD_HANDLES) return 6u;
        auto& s = m_vhd[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return 6u;
        if (secSz == 512u || secSz == 4096u) s.sectorSize = secSz;
        if (newGuid) { for (int g = 0; g < 16; ++g) s.guid[g] = newGuid[g]; }
        return 0u;
    }

    uint32_t vhdGetPhysicalPath(uint32_t pid, uint64_t handle, char* outPath, size_t cap) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_VHD_HANDLE_TAG || idx >= MAX_VHD_HANDLES) return 6u;
        auto& s = m_vhd[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return 6u;
        if (!s.attached) return 21u; // ERROR_NOT_READY
        copyCstr(outPath, cap, "\\\\.\\PhysicalDrive");
        uint32_t base = cstrLen(outPath);
        if (base + 2u < cap) writeU32Dec(outPath + base, cap - base, s.diskNumber);
        return 0u;
    }

    uint32_t vhdCompact(uint32_t pid, uint64_t handle, uint64_t& outNewPhys) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(handle & 0xFFu);
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_VHD_HANDLE_TAG || idx >= MAX_VHD_HANDLES) return 6u;
        auto& s = m_vhd[idx];
        if (!s.active || s.handle != handle || s.ownerPid != pid) return 6u;
        if (s.physicalSize > 1048576ULL) s.physicalSize = s.physicalSize / 2ULL;
        ++m_vhdCompactionsTotal;
        outNewPhys = s.physicalSize;
        return 0u;
    }

    void noteApOp() noexcept {
        __atomic_add_fetch(&m_apOpsTotal, 1u, __ATOMIC_RELAXED);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqTicketGuard guard(m_lock);
        for (size_t i = 0; i < MAX_RAS_CONNS; ++i) {
            if (m_ras[i].active && m_ras[i].ownerPid == pid) {
                m_ras[i].active = false;
                if (m_rasConnsActive > 0u) --m_rasConnsActive;
                ++m_rasConnsReclaimed;
            }
        }
        for (size_t i = 0; i < MAX_CMS_HANDLES; ++i) {
            if (m_cms[i].active && m_cms[i].ownerPid == pid) {
                bool wasXform = m_cms[i].isTransform;
                m_cms[i].active = false;
                if (wasXform) { if (m_cmsXformsActive > 0u) --m_cmsXformsActive; }
                else          { if (m_cmsProfilesActive > 0u) --m_cmsProfilesActive; }
                ++m_cmsHandlesReclaimed;
            }
        }
        for (size_t i = 0; i < MAX_VHD_HANDLES; ++i) {
            if (m_vhd[i].active && m_vhd[i].ownerPid == pid) {
                if (m_vhd[i].attached && m_vhdAttachedCount > 0u) --m_vhdAttachedCount;
                m_vhd[i].active = false;
                m_vhd[i].attached = false;
                if (m_vhdHandlesActive > 0u) --m_vhdHandlesActive;
                ++m_vhdHandlesReclaimed;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaM90Telemetry& tel, uint32_t wdkCalls, uint32_t apiSetCnt) noexcept {
        IrqTicketGuard guard(m_lock);
        tel = micant::abi::MicaM90Telemetry{};
        tel.magic               = micant::abi::MICA_M90_MAGIC;
        tel.rasConnsOpened      = m_rasConnsOpened;
        tel.rasConnsActive      = m_rasConnsActive;
        tel.rasConnsReclaimed   = m_rasConnsReclaimed;
        tel.normOpsTotal        = m_normOpsTotal;
        tel.idnConversionsTotal = m_idnConversionsTotal;
        tel.cmsProfilesOpened   = m_cmsProfilesOpened;
        tel.cmsProfilesActive   = m_cmsProfilesActive;
        tel.cmsXformsOpened     = m_cmsXformsOpened;
        tel.cmsXformsActive     = m_cmsXformsActive;
        tel.cmsHandlesReclaimed = m_cmsHandlesReclaimed;
        tel.cmsColorsTranslated = m_cmsColorsTranslated;
        tel.vhdHandlesOpened    = m_vhdHandlesOpened;
        tel.vhdHandlesActive    = m_vhdHandlesActive;
        tel.vhdHandlesReclaimed = m_vhdHandlesReclaimed;
        tel.vhdAttachedCount    = m_vhdAttachedCount;
        tel.vhdCompactionsTotal = m_vhdCompactionsTotal;
        tel.apOpsTotal          = __atomic_load_n(&m_apOpsTotal, __ATOMIC_ACQUIRE);
        tel.wdkUtf8RadixCalls   = wdkCalls;
        tel.wdkExportCount      = 352u;
        tel.knownDllCount       = 74u;
        tel.apiSetCount         = apiSetCnt;
    }

private:
    BareMetalM90Engine() = default;

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool          m_initialized{false};
    RasConnSlot   m_ras[MAX_RAS_CONNS]{};
    CmsHandleSlot m_cms[MAX_CMS_HANDLES]{};
    VhdSlot       m_vhd[MAX_VHD_HANDLES]{};
    uint32_t      m_nextRasSeq{1};
    uint32_t      m_nextCmsSeq{1};
    uint32_t      m_nextVhdSeq{1};
    uint32_t      m_nextDiskNum{2};
    uint32_t      m_rasConnsOpened{0};
    uint32_t      m_rasConnsActive{0};
    uint32_t      m_rasConnsReclaimed{0};
    uint32_t      m_normOpsTotal{0};
    uint32_t      m_idnConversionsTotal{0};
    uint32_t      m_cmsProfilesOpened{0};
    uint32_t      m_cmsProfilesActive{0};
    uint32_t      m_cmsXformsOpened{0};
    uint32_t      m_cmsXformsActive{0};
    uint32_t      m_cmsHandlesReclaimed{0};
    uint32_t      m_cmsColorsTranslated{0};
    uint32_t      m_vhdHandlesOpened{0};
    uint32_t      m_vhdHandlesActive{0};
    uint32_t      m_vhdHandlesReclaimed{0};
    uint32_t      m_vhdAttachedCount{0};
    uint32_t      m_vhdCompactionsTotal{0};
    volatile uint32_t m_apOpsTotal{0};
};

} // namespace micant::km::ras_norm_cms_vhd90_baremetal
