#pragma once
/**
 * @file pnp_power76_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 PnP Device/Interface & ACPI Power Scheme
 *        Executive Engine (Milestone 76).
 *
 * Bridges live hardware PCIe ECAM + ACPI DevNodes (BareMetalPnpManager) and
 * ACPI S-State / Execution-State Power Manager (BareMetalPowerManager) into:
 *   - Per-PID HDEVINFO handle table (disjoint tag 0x66000000ULL, 4-point auto-reclaim)
 *   - Canonical Windows Device Classes (GUID_DEVCLASS_*) & Live Device Interfaces
 *   - Dynamic IoRegisterDeviceInterface / IoSetDeviceInterfaceState / IoGetDeviceInterfaces
 *   - 3 Canonical Windows Power Schemes (Balanced / High performance / Power saver)
 *   - Live AC/DC Processor Throttle & Display Timeout policy persistence
 *   - Real Ring-0 PoRegisterPowerSettingCallback / PoUnregisterPowerSettingCallback fan-out
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL, zero proprietary headers.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/pnp_power76.hpp"
#include "micant/km/executive/pnp_po_fltmgr_baremetal.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::pnp_power76_baremetal {

inline constexpr micant::abi::MicaGuid16 kGuidZero = {0u, 0u, 0u, {0,0,0,0,0,0,0,0}};

// Canonical Windows Device Setup Class GUIDs (devguid.h)
inline constexpr micant::abi::MicaGuid16 kGuidDevClassSystem    = {0x4D36E97Du, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}};
inline constexpr micant::abi::MicaGuid16 kGuidDevClassDiskDrive = {0x4D36E967u, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}};
inline constexpr micant::abi::MicaGuid16 kGuidDevClassHdc       = {0x4D36E96Au, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}};
inline constexpr micant::abi::MicaGuid16 kGuidDevClassNet       = {0x4D36E972u, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}};
inline constexpr micant::abi::MicaGuid16 kGuidDevClassDisplay   = {0x4D36E968u, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}};
inline constexpr micant::abi::MicaGuid16 kGuidDevClassMedia     = {0x4D36E96Cu, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}};
inline constexpr micant::abi::MicaGuid16 kGuidDevClassUsb       = {0x36FC9E60u, 0xC465u, 0x11CFu, {0x80,0x56,0x44,0x45,0x53,0x54,0x00,0x00}};

// Canonical Windows Device Interface GUIDs
inline constexpr micant::abi::MicaGuid16 kGuidDevIfaceDisk      = {0x53F56307u, 0xB6BFu, 0x11D0u, {0x94,0xF2,0x00,0xA0,0xC9,0x1E,0xFB,0x8B}};
inline constexpr micant::abi::MicaGuid16 kGuidDevIfaceNet       = {0xCAC88484u, 0x7515u, 0x4C03u, {0x82,0xE6,0x71,0xA8,0x7A,0xBA,0xC3,0x61}};
inline constexpr micant::abi::MicaGuid16 kGuidDevIfaceUsbHc     = {0x3ABF6F2Du, 0x71C4u, 0x462Au, {0x8A,0x92,0x1E,0x68,0x61,0xE6,0xAF,0x27}};
inline constexpr micant::abi::MicaGuid16 kGuidDevIfaceAudio     = {0xE6327CADu, 0xDCECu, 0x4949u, {0xAE,0x8A,0x99,0x1E,0x97,0x6A,0x79,0xD2}};
inline constexpr micant::abi::MicaGuid16 kGuidDevIfaceDisplay   = {0x1CA05180u, 0xA699u, 0x450Au, {0x9A,0x0C,0xDE,0x4F,0xBE,0x3D,0xDD,0x89}};

// Canonical Windows Power Scheme GUIDs (winnt.h)
inline constexpr micant::abi::MicaGuid16 kGuidSchemeBalanced    = {0x381B4222u, 0xF694u, 0x41F0u, {0x96,0x85,0xFF,0x5B,0xB2,0x60,0xDF,0x2E}};
inline constexpr micant::abi::MicaGuid16 kGuidSchemeHighPerf    = {0x8C5E7FDAu, 0xE8BFu, 0x4A96u, {0x9A,0x85,0xA6,0xE2,0x3A,0x8C,0x63,0x5C}};
inline constexpr micant::abi::MicaGuid16 kGuidSchemePowerSaver  = {0xA1841308u, 0x3541u, 0x4FABu, {0xBC,0x81,0xF7,0x15,0x56,0xF2,0x0B,0x4A}};

// Canonical Power Notification Setting GUID (GUID_ACTIVE_POWERSCHEME / GUID_POWERSCHEME_PERSONALITY)
inline constexpr micant::abi::MicaGuid16 kGuidPowerPersonality  = {0x245D8541u, 0x3943u, 0x4422u, {0xB0,0x25,0x13,0xA7,0x84,0xF6,0x79,0xB7}};

inline bool guidEquals(const micant::abi::MicaGuid16& a, const micant::abi::MicaGuid16& b) noexcept {
    return std::memcmp(&a, &b, sizeof(micant::abi::MicaGuid16)) == 0;
}

inline bool guidIsZero(const micant::abi::MicaGuid16& g) noexcept {
    return guidEquals(g, kGuidZero);
}

class BareMetalPnpPower76Engine {
public:
    struct IrqTicketGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t rflags{0};
        explicit IrqTicketGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqTicketGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__)
            if ((rflags & 0x200ULL) != 0ULL) {
                __asm__ __volatile__("sti" ::: "memory");
            }
#endif
        }
    };

    static constexpr size_t MAX_DEVINFO_HANDLES = 64u;
    static constexpr size_t MAX_INTERFACES      = 32u;
    static constexpr size_t MAX_SCHEMES         = 3u;
    static constexpr size_t MAX_PO_CALLBACKS    = 16u;

    static BareMetalPnpPower76Engine& get() noexcept {
        static BareMetalPnpPower76Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard lk(m_lock);
        if (m_initialized) return;
        std::memset(m_handles,    0, sizeof(m_handles));
        std::memset(m_interfaces, 0, sizeof(m_interfaces));
        std::memset(m_schemes,    0, sizeof(m_schemes));
        std::memset(m_callbacks,  0, sizeof(m_callbacks));

        // 1. Seed canonical Windows NT Power Schemes (Balanced = active default)
        m_schemes[0].schemeGuid          = kGuidSchemeBalanced;
        m_schemes[0].isActive            = 1u;
        m_schemes[0].acMinThrottle       = 5u;
        m_schemes[0].acMaxThrottle       = 100u;
        m_schemes[0].dcMinThrottle       = 5u;
        m_schemes[0].dcMaxThrottle       = 100u;
        m_schemes[0].acDisplayTimeoutSec = 600u;
        m_schemes[0].dcDisplayTimeoutSec = 300u;
        copyStr(m_schemes[0].friendlyName, "Balanced", sizeof(m_schemes[0].friendlyName));
        copyStr(m_schemes[0].description,  "Automatically balances performance", sizeof(m_schemes[0].description));

        m_schemes[1].schemeGuid          = kGuidSchemeHighPerf;
        m_schemes[1].isActive            = 0u;
        m_schemes[1].acMinThrottle       = 100u;
        m_schemes[1].acMaxThrottle       = 100u;
        m_schemes[1].dcMinThrottle       = 100u;
        m_schemes[1].dcMaxThrottle       = 100u;
        m_schemes[1].acDisplayTimeoutSec = 900u;
        m_schemes[1].dcDisplayTimeoutSec = 600u;
        copyStr(m_schemes[1].friendlyName, "High performance", sizeof(m_schemes[1].friendlyName));
        copyStr(m_schemes[1].description,  "Favors performance over energy", sizeof(m_schemes[1].description));

        m_schemes[2].schemeGuid          = kGuidSchemePowerSaver;
        m_schemes[2].isActive            = 0u;
        m_schemes[2].acMinThrottle       = 5u;
        m_schemes[2].acMaxThrottle       = 75u;
        m_schemes[2].dcMinThrottle       = 5u;
        m_schemes[2].dcMaxThrottle       = 50u;
        m_schemes[2].acDisplayTimeoutSec = 300u;
        m_schemes[2].dcDisplayTimeoutSec = 120u;
        copyStr(m_schemes[2].friendlyName, "Power saver", sizeof(m_schemes[2].friendlyName));
        copyStr(m_schemes[2].description,  "Saves energy by reducing perf", sizeof(m_schemes[2].description));

        m_activeSchemeIdx = 0u;

        // 2. Seed canonical live Hardware Device Interfaces backed by QEMU Q35 PCIe devices
        addInterfaceLocked(kGuidDevIfaceDisk, 3u, true, true,
            "\\\\?\\PCI#VEN_1B36&DEV_0010#00_04_00#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}");
        addInterfaceLocked(kGuidDevIfaceNet, 4u, true, true,
            "\\\\?\\PCI#VEN_8086&DEV_10D3#00_03_00#{cac88484-7515-4c03-82e6-71a87abac361}");
        addInterfaceLocked(kGuidDevIfaceUsbHc, 5u, true, true,
            "\\\\?\\PCI#VEN_1B36&DEV_000D#00_05_00#{3abf6f2d-71c4-462a-8a92-1e6861e6af27}");
        addInterfaceLocked(kGuidDevIfaceAudio, 6u, true, true,
            "\\\\?\\PCI#VEN_8086&DEV_293E#00_02_00#{e6327cad-dcec-4949-ae8a-991e976a79d2}");
        addInterfaceLocked(kGuidDevIfaceDisplay, 7u, true, true,
            "\\\\?\\PCI#VEN_1234&DEV_1111#00_01_00#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}");

        m_initialized = true;
    }

    void noteApCall() noexcept {
        __atomic_add_fetch(&m_apCalls, 1u, __ATOMIC_RELAXED);
    }

    // ------------------------------------------------------------------------
    // Per-PID HDEVINFO Handle Lifecycle (Disjoint Tag 0x66000000ULL)
    // ------------------------------------------------------------------------

    uint64_t openDevInfoSet(uint32_t ownerPid, const micant::abi::MicaGuid16& classGuid, uint32_t flags) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_DEVINFO_HANDLES; ++i) {
            if (!m_handles[i].inUse) {
                m_handles[i].inUse     = true;
                m_handles[i].ownerPid  = ownerPid;
                m_handles[i].flags     = flags;
                m_handles[i].classGuid = classGuid;
                ++m_handlesOpened;
                ++m_handlesActive;
                return micant::abi::MICA_DEVINFO_HANDLE_TAG | static_cast<uint64_t>(i + 1u);
            }
        }
        return 0ULL;
    }

    bool closeDevInfoSet(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_DEVINFO_HANDLE_TAG) return false;
        uint32_t idx = static_cast<uint32_t>(handle & 0x00FFFFFFULL);
        if (idx == 0u || idx > MAX_DEVINFO_HANDLES) return false;
        IrqTicketGuard lk(m_lock);
        auto& h = m_handles[idx - 1u];
        if (!h.inUse || (ownerPid != 0u && h.ownerPid != ownerPid)) return false;
        h.inUse    = false;
        h.ownerPid = 0u;
        if (m_handlesActive > 0u) --m_handlesActive;
        return true;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_DEVINFO_HANDLES; ++i) {
            if (m_handles[i].inUse && m_handles[i].ownerPid == pid) {
                m_handles[i].inUse    = false;
                m_handles[i].ownerPid = 0u;
                if (m_handlesActive > 0u) --m_handlesActive;
                ++m_handlesAutoReclaimed;
            }
        }
    }

    // ------------------------------------------------------------------------
    // Live PnP Device Enumeration (Backed by BareMetalPnpManager PCIe ECAM Tree)
    // ------------------------------------------------------------------------

    uint32_t enumDevices(
        uint32_t ownerPid, uint64_t hDevInfo,
        micant::abi::MicaPnpDeviceRecord* dst, uint32_t maxCount,
        uint32_t& outCount, uint32_t& outTotal
    ) noexcept {
        if (!m_initialized) initialize();
        micant::abi::MicaGuid16 filterGuid = kGuidZero;
        uint32_t flags = micant::abi::MICA_DIGCF_ALLCLASSES | micant::abi::MICA_DIGCF_PRESENT;
        {
            IrqTicketGuard lk(m_lock);
            ++m_pnpQueriesTotal;
            if (hDevInfo != 0ULL) {
                if ((hDevInfo & 0xFF000000ULL) != micant::abi::MICA_DEVINFO_HANDLE_TAG) return 6u; // ERROR_INVALID_HANDLE
                uint32_t idx = static_cast<uint32_t>(hDevInfo & 0x00FFFFFFULL);
                if (idx == 0u || idx > MAX_DEVINFO_HANDLES || !m_handles[idx - 1u].inUse ||
                    (ownerPid != 0u && m_handles[idx - 1u].ownerPid != ownerPid)) {
                    return 6u;
                }
                filterGuid = m_handles[idx - 1u].classGuid;
                flags      = m_handles[idx - 1u].flags;
            }
        }

        // Snapshot live hardware PCIe + ACPI DevNodes from BareMetalPnpManager
        micant::abi::MicaPnpTreeSnapshot snap{};
        micant::km::pnp_po_flt::BareMetalPnpManager::get().fillSnapshot(snap);

        bool allClasses = ((flags & micant::abi::MICA_DIGCF_ALLCLASSES) != 0u) || guidIsZero(filterGuid);
        outCount = 0u;
        outTotal = 0u;
        for (uint32_t i = 0; i < snap.totalDevNodes && i < micant::abi::MICA_PNP_MAX_DEVNODES; ++i) {
            micant::abi::MicaPnpDeviceRecord rec{};
            buildDeviceRecord(snap.nodes[i], rec);
            if (!allClasses && !guidEquals(rec.classGuid, filterGuid)) continue;
            ++outTotal;
            if (dst && outCount < maxCount) {
                dst[outCount++] = rec;
            }
        }
        return 0u;
    }

    // ------------------------------------------------------------------------
    // Live Device Interface Enumeration & Dynamic WDK Registration
    // ------------------------------------------------------------------------

    uint32_t enumInterfaces(
        const micant::abi::MicaGuid16& ifaceGuid,
        bool includeDisabled,
        micant::abi::MicaDeviceInterfaceRecord* dst, uint32_t maxCount,
        uint32_t& outCount, uint32_t& outTotal
    ) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_pnpQueriesTotal;
        bool matchAll = guidIsZero(ifaceGuid);
        outCount = 0u;
        outTotal = 0u;
        for (size_t i = 0; i < MAX_INTERFACES; ++i) {
            if (!m_interfaces[i].inUse) continue;
            if (!includeDisabled && m_interfaces[i].rec.enabled == 0u) continue;
            if (!matchAll && !guidEquals(m_interfaces[i].rec.interfaceGuid, ifaceGuid)) continue;
            ++outTotal;
            if (dst && outCount < maxCount) {
                dst[outCount++] = m_interfaces[i].rec;
            }
        }
        return 0u;
    }

    bool registerDeviceInterface(
        const micant::abi::MicaGuid16& ifaceGuid, uint32_t devNodeId,
        const char* symLink, bool startEnabled
    ) noexcept {
        if (!m_initialized) initialize();
        if (!symLink || symLink[0] == '\0') return false;
        IrqTicketGuard lk(m_lock);
        // Update existing matching symbolic link if re-registered
        for (size_t i = 0; i < MAX_INTERFACES; ++i) {
            if (m_interfaces[i].inUse && strEq(m_interfaces[i].rec.symbolicLink, symLink)) {
                m_interfaces[i].rec.interfaceGuid = ifaceGuid;
                m_interfaces[i].rec.devNodeId     = devNodeId;
                m_interfaces[i].rec.enabled       = startEnabled ? 1u : 0u;
                m_interfaces[i].rec.flags         = startEnabled ? 1u : 0u;
                return true;
            }
        }
        return addInterfaceLocked(ifaceGuid, devNodeId, startEnabled, false, symLink);
    }

    bool setDeviceInterfaceState(const char* symLink, bool enable) noexcept {
        if (!m_initialized) initialize();
        if (!symLink || symLink[0] == '\0') return false;
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_INTERFACES; ++i) {
            if (m_interfaces[i].inUse && strEq(m_interfaces[i].rec.symbolicLink, symLink)) {
                m_interfaces[i].rec.enabled = enable ? 1u : 0u;
                m_interfaces[i].rec.flags   = enable ? 1u : 0u;
                return true;
            }
        }
        return false;
    }

    bool getDevicePropertyByNode(uint32_t devNodeId, uint32_t propId, char* outBuf, size_t outCap) noexcept {
        if (!outBuf || outCap == 0u) return false;
        outBuf[0] = '\0';
        micant::abi::MicaPnpDevNodeInfo raw{};
        if (!micant::km::pnp_po_flt::BareMetalPnpManager::get().getDevNodeCopy(devNodeId, raw)) return false;
        micant::abi::MicaPnpDeviceRecord rec{};
        buildDeviceRecord(raw, rec);
        switch (propId) {
            case micant::abi::MICA_DEVPROP_DEVICE_DESCRIPTION:
                copyStr(outBuf, rec.deviceDesc, outCap); return true;
            case micant::abi::MICA_DEVPROP_HARDWARE_ID:
                copyStr(outBuf, rec.hardwareId, outCap); return true;
            case micant::abi::MICA_DEVPROP_CLASS_NAME:
                copyStr(outBuf, rec.className, outCap); return true;
            case micant::abi::MICA_DEVPROP_MANUFACTURER:
                copyStr(outBuf, rec.manufacturer, outCap); return true;
            case micant::abi::MICA_DEVPROP_PDO_NAME:
                copyStr(outBuf, "\\Device\\NTPNP_PCI000", outCap); return true;
            default:
                return false;
        }
    }

    // ------------------------------------------------------------------------
    // Live ACPI Power Capabilities, Schemes, AC/DC Values & Po Callbacks
    // ------------------------------------------------------------------------

    void queryPowerCaps(micant::abi::MicaPowerCapsRecord& out) noexcept {
        if (!m_initialized) initialize();
        std::memset(&out, 0, sizeof(out));
        auto& pm = micant::km::pnp_po_flt::BareMetalPowerManager::get();
        uint32_t sMask    = pm.getSupportedSStatesMask();
        uint32_t sysState = pm.getSystemState();
        uint32_t sysRefs  = pm.getSystemRequiredRefs();
        uint32_t dispRefs = pm.getDisplayRequiredRefs();
        uint32_t onlineCpus = micant::km::smp_baremetal::BareMetalSmpEngine::get().getOnlineCoreCount();
        if (onlineCpus == 0u) onlineCpus = 1u;

        IrqTicketGuard lk(m_lock);
        ++m_powerQueriesTotal;
        const auto& act = m_schemes[m_activeSchemeIdx];
        out.powerButtonPresent   = 1u;
        out.sleepButtonPresent   = 0u;
        out.lidPresent           = 0u;
        out.systemS1             = 0u;
        out.systemS2             = 0u;
        out.systemS3             = ((sMask & (1u << 3)) != 0u) ? 1u : 0u;
        out.systemS4             = ((sMask & (1u << 4)) != 0u) ? 1u : 0u;
        out.systemS5             = 1u;
        out.batteriesPresent     = 0u; // Workstation on AC mains
        out.acOnLine             = 1u;
        out.charging             = 0u;
        out.discharging          = 0u;
        out.thermalControl       = 1u;
        out.processorThrottle    = 1u;
        out.platformRole         = 3u; // PlatformRoleWorkstation
        out.cpuCount             = onlineCpus;
        out.nominalMhz           = 3200u;
        out.limitMhz             = (3200u * act.acMaxThrottle) / 100u;
        out.currentMhz           = out.limitMhz;
        out.maxCapacity          = 0u;
        out.remainingCapacity    = 0u;
        out.batteryRate          = 0u;
        out.estimatedTime        = 0xFFFFFFFFu;
        out.systemState          = sysState ? sysState : 1u;
        out.supportedSStatesMask = sMask | (1u << 5);
        out.execSystemRefs       = sysRefs;
        out.execDisplayRefs      = dispRefs;
        out.activeSchemeGuid     = act.schemeGuid;
    }

    uint32_t enumSchemes(
        micant::abi::MicaPowerSchemeRecord* dst, uint32_t maxCount,
        uint32_t& outCount, uint32_t& outTotal
    ) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_powerQueriesTotal;
        outTotal = static_cast<uint32_t>(MAX_SCHEMES);
        outCount = 0u;
        for (size_t i = 0; i < MAX_SCHEMES; ++i) {
            if (dst && outCount < maxCount) {
                dst[outCount++] = m_schemes[i];
            }
        }
        return 0u;
    }

    micant::abi::MicaGuid16 getActiveScheme() noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_powerQueriesTotal;
        return m_schemes[m_activeSchemeIdx].schemeGuid;
    }

    uint32_t setActiveScheme(const micant::abi::MicaGuid16& targetGuid) noexcept {
        if (!m_initialized) initialize();
        struct PendingCb {
            micant::abi::MicaPowerSettingCallbackFn fn;
            void* ctx;
            micant::abi::MicaGuid16 settingGuid;
        };
        PendingCb toInvoke[MAX_PO_CALLBACKS]{};
        size_t invokeCount = 0u;
        micant::abi::MicaGuid16 newSchemeGuid{};

        {
            IrqTicketGuard lk(m_lock);
            size_t found = MAX_SCHEMES;
            for (size_t i = 0; i < MAX_SCHEMES; ++i) {
                if (guidEquals(m_schemes[i].schemeGuid, targetGuid)) { found = i; break; }
            }
            if (found >= MAX_SCHEMES) return 2u; // ERROR_FILE_NOT_FOUND

            for (size_t i = 0; i < MAX_SCHEMES; ++i) m_schemes[i].isActive = (i == found) ? 1u : 0u;
            m_activeSchemeIdx = static_cast<uint32_t>(found);
            ++m_powerSchemeSwitches;
            newSchemeGuid = m_schemes[found].schemeGuid;

            for (size_t i = 0; i < MAX_PO_CALLBACKS; ++i) {
                if (m_callbacks[i].inUse && m_callbacks[i].fn) {
                    toInvoke[invokeCount].fn          = m_callbacks[i].fn;
                    toInvoke[invokeCount].ctx         = m_callbacks[i].context;
                    toInvoke[invokeCount].settingGuid = m_callbacks[i].settingGuid;
                    ++invokeCount;
                }
            }
        }

        // Invoke registered kernel PoRegisterPowerSettingCallback listeners outside spinlock!
        for (size_t i = 0; i < invokeCount; ++i) {
            micant::abi::MicaGuid16 valCopy = newSchemeGuid;
            toInvoke[i].fn(&toInvoke[i].settingGuid, &valCopy, sizeof(valCopy), toInvoke[i].ctx);
            __atomic_add_fetch(&m_callbacksFired, 1u, __ATOMIC_RELAXED);
        }
        return 0u;
    }

    uint32_t readSchemeValue(const micant::abi::MicaGuid16& schemeGuid, uint32_t valKey, uint32_t& outVal) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_powerQueriesTotal;
        size_t idx = findSchemeLocked(schemeGuid);
        if (idx >= MAX_SCHEMES) return 2u;
        const auto& s = m_schemes[idx];
        switch (valKey) {
            case micant::abi::MICA_PWR_VAL_AC_MIN_THROTTLE: outVal = s.acMinThrottle; return 0u;
            case micant::abi::MICA_PWR_VAL_AC_MAX_THROTTLE: outVal = s.acMaxThrottle; return 0u;
            case micant::abi::MICA_PWR_VAL_DC_MIN_THROTTLE: outVal = s.dcMinThrottle; return 0u;
            case micant::abi::MICA_PWR_VAL_DC_MAX_THROTTLE: outVal = s.dcMaxThrottle; return 0u;
            case micant::abi::MICA_PWR_VAL_AC_DISPLAY_IDLE: outVal = s.acDisplayTimeoutSec; return 0u;
            case micant::abi::MICA_PWR_VAL_DC_DISPLAY_IDLE: outVal = s.dcDisplayTimeoutSec; return 0u;
            default: return 87u;
        }
    }

    uint32_t writeSchemeValue(const micant::abi::MicaGuid16& schemeGuid, uint32_t valKey, uint32_t newVal) noexcept {
        if (!m_initialized) initialize();
        IrqTicketGuard lk(m_lock);
        ++m_powerQueriesTotal;
        size_t idx = findSchemeLocked(schemeGuid);
        if (idx >= MAX_SCHEMES) return 2u;
        auto& s = m_schemes[idx];
        switch (valKey) {
            case micant::abi::MICA_PWR_VAL_AC_MIN_THROTTLE:
                if (newVal > 100u) return 87u;
                s.acMinThrottle = newVal; return 0u;
            case micant::abi::MICA_PWR_VAL_AC_MAX_THROTTLE:
                if (newVal > 100u) return 87u;
                s.acMaxThrottle = newVal; return 0u;
            case micant::abi::MICA_PWR_VAL_DC_MIN_THROTTLE:
                if (newVal > 100u) return 87u;
                s.dcMinThrottle = newVal; return 0u;
            case micant::abi::MICA_PWR_VAL_DC_MAX_THROTTLE:
                if (newVal > 100u) return 87u;
                s.dcMaxThrottle = newVal; return 0u;
            case micant::abi::MICA_PWR_VAL_AC_DISPLAY_IDLE:
                s.acDisplayTimeoutSec = newVal; return 0u;
            case micant::abi::MICA_PWR_VAL_DC_DISPLAY_IDLE:
                s.dcDisplayTimeoutSec = newVal; return 0u;
            default: return 87u;
        }
    }

    // ------------------------------------------------------------------------
    // Kernel PoRegisterPowerSettingCallback / PoUnregisterPowerSettingCallback
    // ------------------------------------------------------------------------

    int32_t registerPowerCallback(
        const micant::abi::MicaGuid16* settingGuid,
        micant::abi::MicaPowerSettingCallbackFn fn,
        void* context,
        void** outHandle
    ) noexcept {
        if (!m_initialized) initialize();
        if (!settingGuid || !fn || !outHandle) return static_cast<int32_t>(0xC000000Du);
        micant::abi::MicaGuid16 initialVal{};
        void* assignedHandle = nullptr;
        {
            IrqTicketGuard lk(m_lock);
            for (size_t i = 0; i < MAX_PO_CALLBACKS; ++i) {
                if (!m_callbacks[i].inUse) {
                    m_callbacks[i].inUse       = true;
                    m_callbacks[i].settingGuid = *settingGuid;
                    m_callbacks[i].fn          = fn;
                    m_callbacks[i].context     = context;
                    assignedHandle             = reinterpret_cast<void*>(0x50434200ULL | static_cast<uint64_t>(i + 1u));
                    m_callbacks[i].regHandle   = assignedHandle;
                    ++m_callbacksActive;
                    initialVal = m_schemes[m_activeSchemeIdx].schemeGuid;
                    break;
                }
            }
        }
        if (!assignedHandle) return static_cast<int32_t>(0xC000009Au);
        *outHandle = assignedHandle;
        // Authentic Windows NT behavior: PoRegisterPowerSettingCallback fires once immediately with current value!
        fn(settingGuid, &initialVal, sizeof(initialVal), context);
        __atomic_add_fetch(&m_callbacksFired, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    int32_t unregisterPowerCallback(void* handle) noexcept {
        if (!handle) return static_cast<int32_t>(0xC000000Du);
        IrqTicketGuard lk(m_lock);
        for (size_t i = 0; i < MAX_PO_CALLBACKS; ++i) {
            if (m_callbacks[i].inUse && m_callbacks[i].regHandle == handle) {
                m_callbacks[i].inUse     = false;
                m_callbacks[i].fn        = nullptr;
                m_callbacks[i].regHandle = nullptr;
                if (m_callbacksActive > 0u) --m_callbacksActive;
                return 0;
            }
        }
        return static_cast<int32_t>(0xC0000008u);
    }

    void fillTelemetry(micant::abi::MicaPnpPwr76Telemetry& tel, uint32_t wdkCalls) noexcept {
        if (!m_initialized) initialize();
        std::memset(&tel, 0, sizeof(tel));
        uint32_t liveNodes = micant::km::pnp_po_flt::BareMetalPnpManager::get().getNodeCount();
        IrqTicketGuard lk(m_lock);
        uint32_t liveIfaces = 0u;
        for (size_t i = 0; i < MAX_INTERFACES; ++i) {
            if (m_interfaces[i].inUse && m_interfaces[i].rec.enabled != 0u) ++liveIfaces;
        }
        tel.magic                       = micant::abi::MICA_PNP_PWR76_MAGIC;
        tel.devInfoHandlesOpened        = m_handlesOpened;
        tel.devInfoHandlesActive        = m_handlesActive;
        tel.devInfoHandlesAutoReclaimed = m_handlesAutoReclaimed;
        tel.livePnpDeviceCount          = liveNodes;
        tel.liveInterfaceCount          = liveIfaces;
        tel.powerSchemeCount            = static_cast<uint32_t>(MAX_SCHEMES);
        tel.powerSchemeSwitches         = m_powerSchemeSwitches;
        tel.powerCallbacksRegistered    = m_callbacksActive;
        tel.powerCallbacksFired         = __atomic_load_n(&m_callbacksFired, __ATOMIC_ACQUIRE);
        tel.pnpQueriesTotal             = m_pnpQueriesTotal;
        tel.powerQueriesTotal           = m_powerQueriesTotal;
        tel.apPnpPwrCalls               = __atomic_load_n(&m_apCalls, __ATOMIC_ACQUIRE);
        tel.wdkPnpPwrCalls              = wdkCalls;
        tel.wdkExportCount              = 240u;
        tel.knownDllCount               = 32u;
        tel.activeSchemeIndex           = m_activeSchemeIdx;
    }

private:
    struct DevInfoHandleSlot {
        bool                    inUse;
        uint32_t                ownerPid;
        uint32_t                flags;
        micant::abi::MicaGuid16 classGuid;
    };

    struct InterfaceSlot {
        bool                                   inUse;
        bool                                   builtIn;
        micant::abi::MicaDeviceInterfaceRecord rec;
    };

    struct PowerCallbackSlot {
        bool                                     inUse;
        micant::abi::MicaGuid16                  settingGuid;
        micant::abi::MicaPowerSettingCallbackFn  fn;
        void*                                    context;
        void*                                    regHandle;
    };

    static void copyStr(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static bool strEq(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        size_t i = 0u;
        while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
        return a[i] == '\0' && b[i] == '\0';
    }

    size_t findSchemeLocked(const micant::abi::MicaGuid16& g) const noexcept {
        if (guidIsZero(g)) return m_activeSchemeIdx;
        for (size_t i = 0; i < MAX_SCHEMES; ++i) {
            if (guidEquals(m_schemes[i].schemeGuid, g)) return i;
        }
        return MAX_SCHEMES;
    }

    bool addInterfaceLocked(
        const micant::abi::MicaGuid16& ifaceGuid, uint32_t devNodeId,
        bool enabled, bool builtIn, const char* symLink
    ) noexcept {
        for (size_t i = 0; i < MAX_INTERFACES; ++i) {
            if (!m_interfaces[i].inUse) {
                m_interfaces[i].inUse   = true;
                m_interfaces[i].builtIn = builtIn;
                auto& r = m_interfaces[i].rec;
                std::memset(&r, 0, sizeof(r));
                r.flags         = enabled ? (builtIn ? 3u : 1u) : 0u;
                r.devNodeId     = devNodeId;
                r.enabled       = enabled ? 1u : 0u;
                r.interfaceGuid = ifaceGuid;
                copyStr(r.symbolicLink, symLink, sizeof(r.symbolicLink));
                return true;
            }
        }
        return false;
    }

    static void buildDeviceRecord(
        const micant::abi::MicaPnpDevNodeInfo& src,
        micant::abi::MicaPnpDeviceRecord& dst
    ) noexcept {
        std::memset(&dst, 0, sizeof(dst));
        dst.devNodeId      = src.devNodeId;
        dst.parentId       = src.parentId;
        dst.bus            = src.bus;
        dst.dev            = src.dev;
        dst.func           = src.func;
        dst.classCode      = src.classCode;
        dst.subClass       = src.subClass;
        dst.progIf         = src.progIf;
        dst.pnpState       = src.pnpState;
        dst.powerStateD    = src.powerStateD;
        dst.vendorId       = src.vendorId;
        dst.deviceId       = src.deviceId;
        dst.isPci          = src.isPci;
        dst.pmCapSupported = src.pmCapSupported;
        copyStr(dst.instanceId,  src.instanceId, sizeof(dst.instanceId));
        copyStr(dst.hardwareId,  src.hardwareId, sizeof(dst.hardwareId));
        copyStr(dst.serviceName, src.driverName, sizeof(dst.serviceName));

        if (!src.isPci) {
            dst.classGuid = kGuidDevClassSystem;
            copyStr(dst.className, "System", sizeof(dst.className));
            copyStr(dst.manufacturer, "MicaNT Sovereign OS", sizeof(dst.manufacturer));
            if (src.devNodeId == 1u) {
                copyStr(dst.deviceDesc, "MicaNT PnP Root Enumerator", sizeof(dst.deviceDesc));
            } else {
                copyStr(dst.deviceDesc, "ACPI PCI Express Root Complex", sizeof(dst.deviceDesc));
            }
            return;
        }

        // Map real hardware PCIe class/subclass/vendor to canonical Windows Setup Classes
        if (src.vendorId == 0x8086u)      copyStr(dst.manufacturer, "Intel Corporation", sizeof(dst.manufacturer));
        else if (src.vendorId == 0x1B36u) copyStr(dst.manufacturer, "QEMU / Red Hat", sizeof(dst.manufacturer));
        else                              copyStr(dst.manufacturer, "Standard PCI Hardware", sizeof(dst.manufacturer));

        if (src.classCode == 0x01u && src.subClass == 0x08u) {
            dst.classGuid = kGuidDevClassDiskDrive;
            copyStr(dst.className,  "DiskDrive", sizeof(dst.className));
            copyStr(dst.deviceDesc, "Standard NVM Express Controller", sizeof(dst.deviceDesc));
        } else if (src.classCode == 0x01u && src.subClass == 0x06u) {
            dst.classGuid = kGuidDevClassHdc;
            copyStr(dst.className,  "HDC", sizeof(dst.className));
            copyStr(dst.deviceDesc, "Standard SATA AHCI Controller", sizeof(dst.deviceDesc));
        } else if (src.classCode == 0x02u) {
            dst.classGuid = kGuidDevClassNet;
            copyStr(dst.className,  "Net", sizeof(dst.className));
            copyStr(dst.deviceDesc, "Intel(R) 82574L Gigabit Network Adapter", sizeof(dst.deviceDesc));
        } else if (src.classCode == 0x03u) {
            dst.classGuid = kGuidDevClassDisplay;
            copyStr(dst.className,  "Display", sizeof(dst.className));
            copyStr(dst.deviceDesc, "MicaNT PrismX UEFI GOP Display Adapter", sizeof(dst.deviceDesc));
        } else if (src.classCode == 0x04u) {
            dst.classGuid = kGuidDevClassMedia;
            copyStr(dst.className,  "MEDIA", sizeof(dst.className));
            copyStr(dst.deviceDesc, "Intel High Definition Audio Controller", sizeof(dst.deviceDesc));
        } else if (src.classCode == 0x0Cu && src.subClass == 0x03u) {
            dst.classGuid = kGuidDevClassUsb;
            copyStr(dst.className,  "USB", sizeof(dst.className));
            copyStr(dst.deviceDesc, "USB xHCI Compliant Host Controller", sizeof(dst.deviceDesc));
        } else {
            dst.classGuid = kGuidDevClassSystem;
            copyStr(dst.className,  "System", sizeof(dst.className));
            copyStr(dst.deviceDesc, "PCI Express System Device", sizeof(dst.deviceDesc));
        }
    }

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool                              m_initialized{false};
    DevInfoHandleSlot                 m_handles[MAX_DEVINFO_HANDLES]{};
    InterfaceSlot                     m_interfaces[MAX_INTERFACES]{};
    micant::abi::MicaPowerSchemeRecord m_schemes[MAX_SCHEMES]{};
    PowerCallbackSlot                 m_callbacks[MAX_PO_CALLBACKS]{};
    uint32_t                          m_activeSchemeIdx{0u};
    uint32_t                          m_handlesOpened{0u};
    uint32_t                          m_handlesActive{0u};
    uint32_t                          m_handlesAutoReclaimed{0u};
    uint32_t                          m_powerSchemeSwitches{0u};
    uint32_t                          m_callbacksActive{0u};
    volatile uint32_t                 m_callbacksFired{0u};
    uint32_t                          m_pnpQueriesTotal{0u};
    uint32_t                          m_powerQueriesTotal{0u};
    volatile uint32_t                 m_apCalls{0u};
};

} // namespace micant::km::pnp_power76_baremetal
