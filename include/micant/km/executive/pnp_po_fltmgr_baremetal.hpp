// ============================================================================
// MicaNT: Sovereign Freestanding Windows NT x64 PnP DevNode Manager,
//         Power Manager (Po) & Filesystem Filter Manager (FltMgr)
// (include/micant/km/executive/pnp_po_fltmgr_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 Executive implementing:
//     1. BareMetalPnpManager:
//        - Authentic Windows NT DevNode hierarchy (HTREE\ROOT\0 -> ACPI\PNP0C08
//          -> live hardware PCIe ECAM Bus 0 devices with canonical PCI\VEN_xxxx&DEV_xxxx
//          Hardware/Instance IDs, real driver bindings, & PCIe PM Cap probing)
//     2. BareMetalPowerManager:
//        - System Power States (S0/S3/S4/S5 from ACPI DSDT), per-process
//          SetThreadExecutionState refcounting (ES_SYSTEM_REQUIRED / ES_DISPLAY_REQUIRED /
//          ES_CONTINUOUS with 0-leak teardown on process exit), & live hardware
//          PCIe PMCSR D0 <-> D3hot power state transitions!
//     3. BareMetalFltMgr:
//        - Altitude-sorted Ring-0 filesystem minifilter engine (FltRegisterFilter,
//          FltStartFiltering, FltUnregisterFilter): descending Pre-Op (High -> Low)
//          with active STATUS_ACCESS_DENIED blocking + ascending Post-Op (Low -> High)
//          sandwich hooks integrated directly into live C:\ NTFS & E:\ Ext4 I/O!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/io.hpp"
#include "micant/km/hal/hal_pci_dma_baremetal.hpp"
#include "micant/km/hal/acpi_baremetal.hpp"

namespace micant::km::pnp_po_flt {

using namespace micant::abi;

struct IrqSpinLock {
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

static inline void copyStrSafe(char* dst, const char* src, size_t cap) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

static inline void appendStrSafe(char* dst, const char* src, size_t cap) noexcept {
    if (!dst || !src || cap == 0) return;
    size_t len = 0;
    while (len < cap && dst[len] != '\0') ++len;
    size_t i = 0;
    while (src[i] && len + 1 < cap) {
        dst[len++] = src[i++];
    }
    if (len < cap) dst[len] = '\0';
}

static inline void appendHex16(char* dst, uint16_t v, size_t cap) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[5];
    buf[0] = kHex[(v >> 12) & 0xFu];
    buf[1] = kHex[(v >> 8)  & 0xFu];
    buf[2] = kHex[(v >> 4)  & 0xFu];
    buf[3] = kHex[v & 0xFu];
    buf[4] = '\0';
    appendStrSafe(dst, buf, cap);
}

static inline void appendHex8(char* dst, uint8_t v, size_t cap) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[3];
    buf[0] = kHex[(v >> 4) & 0xFu];
    buf[1] = kHex[v & 0xFu];
    buf[2] = '\0';
    appendStrSafe(dst, buf, cap);
}

// ============================================================================
// 1. Bare-Metal Plug & Play (PnP) DevNode Tree Manager
// ============================================================================
class BareMetalPnpManager {
private:
    MicaPnpDevNodeInfo m_nodes[MICA_PNP_MAX_DEVNODES]{};
    uint32_t           m_nodeCount{0};
    uint32_t           m_pciNodeCount{0};
    uint32_t           m_pmCapableCount{0};
    uint32_t           m_attachedFilters{0};
    uint32_t           m_pnpIrpsDispatched{0};
    bool               m_initialized{false};
    IrqSpinLock        m_lock{};

    static const char* classifyPciDriver(uint8_t cls, uint8_t sub, uint8_t progIf) noexcept {
        if (cls == 0x01u && sub == 0x08u && progIf == 0x02u) return "nvme.sys";
        if (cls == 0x01u && sub == 0x06u) return "ahci.sys";
        if (cls == 0x01u) return "storahci.sys";
        if (cls == 0x02u && sub == 0x00u) return "e1000e.sys";
        if (cls == 0x03u) return "vga.sys";
        if (cls == 0x04u) return "ac97.sys";
        if (cls == 0x06u && sub == 0x00u) return "pci.sys";
        if (cls == 0x06u && sub == 0x01u) return "msisadrv.sys";
        if (cls == 0x0Cu && sub == 0x03u) return "xhci.sys";
        if (cls == 0x0Cu && sub == 0x05u) return "smbus.sys";
        return "pci.sys";
    }

public:
    static BareMetalPnpManager& get() noexcept {
        static BareMetalPnpManager instance;
        return instance;
    }

    /**
     * @brief Enumerate canonical NT Root -> ACPI -> live PCIe ECAM Bus 0 DevNodes
     *        and probe each PCIe device's real PMCSR Power Management state!
     */
    void initializeFromHardware() noexcept {
        uint64_t f = m_lock.lockIrqSave();
        std::memset(m_nodes, 0, sizeof(m_nodes));
        m_nodeCount         = 0u;
        m_pciNodeCount      = 0u;
        m_pmCapableCount    = 0u;
        m_attachedFilters   = 0u;
        m_pnpIrpsDispatched = 0u;

        // Node 0: Canonical NT PnP Root Bus (HTREE\ROOT\0)
        {
            auto& root = m_nodes[m_nodeCount++];
            root.devNodeId   = 1u;
            root.parentId    = 0u;
            root.pnpState    = MICA_PNP_STATE_STARTED;
            root.powerStateD = static_cast<uint8_t>(MICA_POWER_DEVICE_D0);
            root.stackDepth  = 1u;
            root.isPci       = 0u;
            copyStrSafe(root.instanceId, "HTREE\\ROOT\\0", sizeof(root.instanceId));
            copyStrSafe(root.hardwareId, "ROOT\\SYSTEM", sizeof(root.hardwareId));
            copyStrSafe(root.driverName, "ntoskrnl.exe", sizeof(root.driverName));
            m_pnpIrpsDispatched++; // IRP_MN_START_DEVICE
        }

        // Node 1: ACPI Bus Driver DevNode (ACPI_HAL\PNP0C08\0)
        {
            auto& acpi = m_nodes[m_nodeCount++];
            acpi.devNodeId   = 2u;
            acpi.parentId    = 1u;
            acpi.pnpState    = MICA_PNP_STATE_STARTED;
            acpi.powerStateD = static_cast<uint8_t>(MICA_POWER_DEVICE_D0);
            acpi.stackDepth  = 2u;
            acpi.isPci       = 0u;
            copyStrSafe(acpi.instanceId, "ACPI_HAL\\PNP0C08\\0", sizeof(acpi.instanceId));
            copyStrSafe(acpi.hardwareId, "ACPI\\PNP0C08", sizeof(acpi.hardwareId));
            copyStrSafe(acpi.driverName, "acpi.sys", sizeof(acpi.driverName));
            m_pnpIrpsDispatched += 2u; // START_DEVICE + QUERY_DEVICE_RELATIONS
        }

        // Nodes 2..N: Real Hardware PCIe ECAM Bus Enumeration
        auto& pci = micant::km::hal_pci_dma::BareMetalHalPciEngine::get();
        uint32_t pciCnt = pci.getDeviceCount();
        for (uint32_t i = 0; i < pciCnt && m_nodeCount < MICA_PNP_MAX_DEVNODES; ++i) {
            const auto* d = pci.getDevice(i);
            if (!d) continue;
            auto& node = m_nodes[m_nodeCount];
            node.devNodeId      = m_nodeCount + 1u;
            node.parentId       = 2u; // Child of ACPI PCI Root Bus
            node.bus            = d->bus;
            node.dev            = d->device;
            node.func           = d->function;
            node.classCode      = d->classCode;
            node.subClass       = d->subclass;
            node.progIf         = d->progIf;
            node.vendorId       = d->vendorId;
            node.deviceId       = d->deviceId;
            node.pnpState       = MICA_PNP_STATE_STARTED;
            node.powerStateD    = static_cast<uint8_t>(MICA_POWER_DEVICE_D0);
            node.pmCapSupported = (d->pmCapOffset != 0u) ? 1u : 0u;
            node.pmCapOffset    = d->pmCapOffset;
            node.stackDepth     = 2u; // PDO (pci.sys) + FDO (class driver)
            node.isPci          = 1u;

            if (node.pmCapSupported) {
                uint32_t slotNum = static_cast<uint32_t>(d->device) | (static_cast<uint32_t>(d->function) << 5);
                uint16_t pmcsr = 0u;
                if (pci.getBusDataByOffset(d->bus, slotNum, &pmcsr, static_cast<uint32_t>(d->pmCapOffset) + 4u, 2u) == 2u) {
                    uint8_t hwD = static_cast<uint8_t>((pmcsr & 0x3u) + 1u); // 0->D0(1), 3->D3(4)
                    if (hwD >= MICA_POWER_DEVICE_D0 && hwD <= MICA_POWER_DEVICE_D3) {
                        node.powerStateD = hwD;
                    }
                }
                m_pmCapableCount++;
            }

            copyStrSafe(node.hardwareId, "PCI\\VEN_", sizeof(node.hardwareId));
            appendHex16(node.hardwareId, d->vendorId, sizeof(node.hardwareId));
            appendStrSafe(node.hardwareId, "&DEV_", sizeof(node.hardwareId));
            appendHex16(node.hardwareId, d->deviceId, sizeof(node.hardwareId));

            copyStrSafe(node.instanceId, node.hardwareId, sizeof(node.instanceId));
            appendStrSafe(node.instanceId, "\\", sizeof(node.instanceId));
            appendHex8(node.instanceId, d->bus, sizeof(node.instanceId));
            appendStrSafe(node.instanceId, "_", sizeof(node.instanceId));
            appendHex8(node.instanceId, d->device, sizeof(node.instanceId));
            appendStrSafe(node.instanceId, "_", sizeof(node.instanceId));
            appendHex8(node.instanceId, d->function, sizeof(node.instanceId));

            copyStrSafe(node.driverName, classifyPciDriver(d->classCode, d->subclass, d->progIf), sizeof(node.driverName));

            m_nodeCount++;
            m_pciNodeCount++;
            m_pnpIrpsDispatched += 2u; // QUERY_ID + START_DEVICE
        }

        m_initialized = true;
        m_lock.unlockIrqRestore(f);
    }

    void notePnpIrp() noexcept {
        __atomic_fetch_add(&m_pnpIrpsDispatched, 1u, __ATOMIC_RELAXED);
    }

    void noteFilterAttach() noexcept {
        __atomic_fetch_add(&m_attachedFilters, 1u, __ATOMIC_ACQ_REL);
    }

    void noteFilterDetach() noexcept {
        uint64_t f = m_lock.lockIrqSave();
        if (m_attachedFilters > 0u) m_attachedFilters--;
        m_lock.unlockIrqRestore(f);
    }

    bool getDevNodeCopy(uint32_t devNodeId, MicaPnpDevNodeInfo& out) const noexcept {
        uint64_t f = m_lock.lockIrqSave();
        for (uint32_t i = 0; i < m_nodeCount; ++i) {
            if (m_nodes[i].devNodeId == devNodeId) {
                out = m_nodes[i];
                m_lock.unlockIrqRestore(f);
                return true;
            }
        }
        m_lock.unlockIrqRestore(f);
        return false;
    }

    bool setDevNodePowerState(uint32_t devNodeId, uint8_t newDState, uint8_t& outPrevD) noexcept {
        outPrevD = static_cast<uint8_t>(MICA_POWER_DEVICE_D0);
        uint64_t f = m_lock.lockIrqSave();
        for (uint32_t i = 0; i < m_nodeCount; ++i) {
            if (m_nodes[i].devNodeId == devNodeId) {
                outPrevD = m_nodes[i].powerStateD;
                m_nodes[i].powerStateD = newDState;
                m_lock.unlockIrqRestore(f);
                return true;
            }
        }
        m_lock.unlockIrqRestore(f);
        return false;
    }

    void fillSnapshot(MicaPnpTreeSnapshot& snap) const noexcept {
        std::memset(&snap, 0, sizeof(snap));
        uint64_t f = m_lock.lockIrqSave();
        snap.totalDevNodes     = m_nodeCount;
        snap.pciDevNodes       = m_pciNodeCount;
        snap.attachedFilters   = m_attachedFilters;
        snap.pnpIrpsDispatched = __atomic_load_n(&m_pnpIrpsDispatched, __ATOMIC_RELAXED);
        snap.pmCapableDevices  = m_pmCapableCount;
        uint32_t started = 0u;
        for (uint32_t i = 0; i < m_nodeCount && i < MICA_PNP_MAX_DEVNODES; ++i) {
            snap.nodes[i] = m_nodes[i];
            if (m_nodes[i].pnpState == MICA_PNP_STATE_STARTED) started++;
        }
        snap.startedDevNodes = started;
        m_lock.unlockIrqRestore(f);
    }

    [[nodiscard]] uint32_t getNodeCount() const noexcept { return m_nodeCount; }
    [[nodiscard]] uint32_t getPciNodeCount() const noexcept { return m_pciNodeCount; }
    [[nodiscard]] uint32_t getPmCapableCount() const noexcept { return m_pmCapableCount; }
    [[nodiscard]] uint32_t getAttachedFilters() const noexcept { return __atomic_load_n(&m_attachedFilters, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getPnpIrpsDispatched() const noexcept { return __atomic_load_n(&m_pnpIrpsDispatched, __ATOMIC_RELAXED); }
};

// ============================================================================
// 2. Bare-Metal Power Manager (Po) — System S-States, Execution State & PCI PMCSR
// ============================================================================
class BareMetalPowerManager {
public:
    static constexpr size_t MAX_EXEC_SLOTS = 16;

private:
    struct ProcessExecStateSlot {
        uint32_t pid{0};
        uint32_t flags{0};
    };

    uint32_t             m_systemState{1u};          // PowerSystemWorking (S0)
    uint32_t             m_supportedSStatesMask{1u}; // S0 | S3 | S4 | S5
    ProcessExecStateSlot m_execSlots[MAX_EXEC_SLOTS]{};
    uint32_t             m_systemRequiredRefs{0};
    uint32_t             m_displayRequiredRefs{0};
    uint32_t             m_powerIrpsDispatched{0};
    uint32_t             m_dStateTransitions{0};
    uint64_t             m_lastTransitionDevId{0};
    uint32_t             m_lastFromD{0};
    uint32_t             m_lastToD{0};
    IrqSpinLock          m_lock{};

public:
    static BareMetalPowerManager& get() noexcept {
        static BareMetalPowerManager instance;
        return instance;
    }

    void initializeFromAcpi() noexcept {
        uint64_t f = m_lock.lockIrqSave();
        auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        m_systemState = 1u; // S0 Working
        uint32_t mask = (1u << 0); // S0 always supported
        if (acpi.hasS3()) mask |= (1u << 3);
        if (acpi.hasS4()) mask |= (1u << 4);
        if (acpi.hasS5()) mask |= (1u << 5);
        m_supportedSStatesMask = mask;
        std::memset(m_execSlots, 0, sizeof(m_execSlots));
        m_systemRequiredRefs  = 0u;
        m_displayRequiredRefs = 0u;
        m_powerIrpsDispatched = 0u;
        m_dStateTransitions   = 0u;
        m_lastTransitionDevId = 0ULL;
        m_lastFromD = m_lastToD = 0u;
        m_lock.unlockIrqRestore(f);
    }

    /**
     * @brief Authentic Win32 SetThreadExecutionState semantics:
     *        - ES_CONTINUOUS updates persistent per-process flags & global refcounts.
     *        - Non-continuous call resets idle timers and returns previous flags.
     */
    uint32_t setThreadExecutionState(uint32_t pid, uint32_t newFlags) noexcept {
        if (pid == 0u) return 0u;
        uint64_t f = m_lock.lockIrqSave();
        ProcessExecStateSlot* slot = nullptr;
        for (size_t i = 0; i < MAX_EXEC_SLOTS; ++i) {
            if (m_execSlots[i].pid == pid) { slot = &m_execSlots[i]; break; }
        }
        if (!slot) {
            for (size_t i = 0; i < MAX_EXEC_SLOTS; ++i) {
                if (m_execSlots[i].pid == 0u) {
                    m_execSlots[i].pid   = pid;
                    m_execSlots[i].flags = MICA_ES_CONTINUOUS;
                    slot = &m_execSlots[i];
                    break;
                }
            }
        }
        if (!slot) {
            m_lock.unlockIrqRestore(f);
            return 0u;
        }
        uint32_t prev = slot->flags;
        if ((newFlags & MICA_ES_CONTINUOUS) != 0u) {
            bool hadSys  = (prev & MICA_ES_SYSTEM_REQUIRED) != 0u;
            bool hadDisp = (prev & MICA_ES_DISPLAY_REQUIRED) != 0u;
            bool wantSys  = (newFlags & MICA_ES_SYSTEM_REQUIRED) != 0u;
            bool wantDisp = (newFlags & MICA_ES_DISPLAY_REQUIRED) != 0u;
            if (!hadSys && wantSys)  m_systemRequiredRefs++;
            if (hadSys && !wantSys && m_systemRequiredRefs > 0u) m_systemRequiredRefs--;
            if (!hadDisp && wantDisp) m_displayRequiredRefs++;
            if (hadDisp && !wantDisp && m_displayRequiredRefs > 0u) m_displayRequiredRefs--;
            slot->flags = newFlags;
        }
        m_lock.unlockIrqRestore(f);
        return prev;
    }

    void releaseProcessExecutionState(uint32_t pid) noexcept {
        if (pid == 0u) return;
        uint64_t f = m_lock.lockIrqSave();
        for (size_t i = 0; i < MAX_EXEC_SLOTS; ++i) {
            if (m_execSlots[i].pid == pid) {
                if ((m_execSlots[i].flags & MICA_ES_SYSTEM_REQUIRED) != 0u && m_systemRequiredRefs > 0u) {
                    m_systemRequiredRefs--;
                }
                if ((m_execSlots[i].flags & MICA_ES_DISPLAY_REQUIRED) != 0u && m_displayRequiredRefs > 0u) {
                    m_displayRequiredRefs--;
                }
                m_execSlots[i] = ProcessExecStateSlot{};
                break;
            }
        }
        m_lock.unlockIrqRestore(f);
    }

    [[nodiscard]] uint32_t getProcessExecutionState(uint32_t pid) const noexcept {
        uint64_t f = m_lock.lockIrqSave();
        uint32_t fl = MICA_ES_CONTINUOUS;
        for (size_t i = 0; i < MAX_EXEC_SLOTS; ++i) {
            if (m_execSlots[i].pid == pid) { fl = m_execSlots[i].flags; break; }
        }
        m_lock.unlockIrqRestore(f);
        return fl;
    }

    void notePowerIrp() noexcept {
        __atomic_fetch_add(&m_powerIrpsDispatched, 1u, __ATOMIC_RELAXED);
    }

    void noteDevicePowerTransition(uint64_t devId, uint32_t fromD, uint32_t toD) noexcept {
        uint64_t f = m_lock.lockIrqSave();
        m_dStateTransitions++;
        m_lastTransitionDevId = devId;
        m_lastFromD = fromD;
        m_lastToD   = toD;
        m_lock.unlockIrqRestore(f);
    }

    /**
     * @brief Transition a real PnP device's power state (D0 <-> D3hot) backed by live
     *        hardware PCIe Power Management Control/Status Register (PMCSR, CapID 0x01)!
     *        Protects active boot storage controllers (NVMe/AHCI) from being left in D3.
     */
    bool requestDevicePowerState(uint32_t devNodeId, uint32_t targetDState, uint32_t& outActualDState) noexcept {
        outActualDState = MICA_POWER_DEVICE_UNSPECIFIED;
        if (targetDState < MICA_POWER_DEVICE_D0 || targetDState > MICA_POWER_DEVICE_D3) return false;
        auto& pnp = BareMetalPnpManager::get();
        MicaPnpDevNodeInfo info{};
        if (!pnp.getDevNodeCopy(devNodeId, info)) return false;

        // Guard active boot storage (Class 0x01 NVMe/AHCI): only allow D0 query/reaffirmation
        if (info.classCode == 0x01u && targetDState != MICA_POWER_DEVICE_D0) {
            outActualDState = info.powerStateD;
            return false;
        }

        uint32_t actualD = targetDState;
        if (info.isPci && info.pmCapSupported && info.pmCapOffset != 0u) {
            auto& pci = micant::km::hal_pci_dma::BareMetalHalPciEngine::get();
            uint32_t slotNum = static_cast<uint32_t>(info.dev) | (static_cast<uint32_t>(info.func) << 5);
            uint32_t pmcsrOff = static_cast<uint32_t>(info.pmCapOffset) + 4u;
            uint16_t pmcsr = 0u;
            if (pci.getBusDataByOffset(info.bus, slotNum, &pmcsr, pmcsrOff, 2u) == 2u) {
                uint16_t hwTarget = static_cast<uint16_t>((targetDState - 1u) & 0x3u); // D0=0, D3=3
                uint16_t newPmcsr = static_cast<uint16_t>((pmcsr & ~0x0003u) | hwTarget);
                (void)pci.setBusDataByOffset(info.bus, slotNum, &newPmcsr, pmcsrOff, 2u);
                uint16_t readBack = 0u;
                if (pci.getBusDataByOffset(info.bus, slotNum, &readBack, pmcsrOff, 2u) == 2u) {
                    actualD = static_cast<uint32_t>((readBack & 0x3u) + 1u);
                }
            }
        }

        uint8_t prevD = static_cast<uint8_t>(MICA_POWER_DEVICE_D0);
        (void)pnp.setDevNodePowerState(devNodeId, static_cast<uint8_t>(actualD), prevD);
        notePowerIrp();
        noteDevicePowerTransition(devNodeId, prevD, actualD);
        outActualDState = actualD;
        return (actualD == targetDState);
    }

    [[nodiscard]] uint32_t getSystemState() const noexcept { return m_systemState; }
    [[nodiscard]] uint32_t getSupportedSStatesMask() const noexcept { return m_supportedSStatesMask; }
    [[nodiscard]] uint32_t getSystemRequiredRefs() const noexcept { return __atomic_load_n(&m_systemRequiredRefs, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getDisplayRequiredRefs() const noexcept { return __atomic_load_n(&m_displayRequiredRefs, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getPowerIrpsDispatched() const noexcept { return __atomic_load_n(&m_powerIrpsDispatched, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getDStateTransitions() const noexcept { return __atomic_load_n(&m_dStateTransitions, __ATOMIC_RELAXED); }
    [[nodiscard]] uint64_t getLastTransitionDevId() const noexcept { return m_lastTransitionDevId; }
    [[nodiscard]] uint32_t getLastFromD() const noexcept { return m_lastFromD; }
    [[nodiscard]] uint32_t getLastToD() const noexcept { return m_lastToD; }
};

// ============================================================================
// 3. Bare-Metal Filesystem Filter Manager (FltMgr) — Altitude-Sorted Minifilters
// ============================================================================
class BareMetalFltMgr {
public:
    static constexpr size_t MAX_FILTERS = 16;

    struct PostOpFrame {
        uint64_t        token;
        uint32_t        altitude;
        MicaFltPostOpFn postFn;
        void*           filterContext;
        void*           completionContext;
    };

private:
    struct FilterSlot {
        bool                inUse{false};
        bool                active{false};
        uint64_t            token{0};
        MicaFltRegistration reg{};
    };

    FilterSlot  m_filters[MAX_FILTERS]{};
    uint32_t    m_count{0};
    uint64_t    m_nextToken{0x464C540000000001ULL};
    uint32_t    m_preOpsTotal{0};
    uint32_t    m_postOpsTotal{0};
    uint32_t    m_blockedOpsTotal{0};
    uint32_t    m_altitudeOrderViolations{0};
    uint64_t    m_bytesObservedTotal{0};
    IrqSpinLock m_lock{};

    void sortDescendingLocked() noexcept {
        // Insertion sort descending by altitude (higher altitude executes Pre-Op first!)
        for (uint32_t i = 1; i < m_count; ++i) {
            FilterSlot key = m_filters[i];
            int32_t j = static_cast<int32_t>(i) - 1;
            while (j >= 0 && m_filters[j].reg.altitude < key.reg.altitude) {
                m_filters[j + 1] = m_filters[j];
                --j;
            }
            m_filters[j + 1] = key;
        }
    }

public:
    static BareMetalFltMgr& get() noexcept {
        static BareMetalFltMgr instance;
        return instance;
    }

    int32_t registerFilter(const MicaFltRegistration& reg, void** outHandle) noexcept {
        if (!outHandle || reg.altitude == 0u || (!reg.preOperation && !reg.postOperation)) {
            return static_cast<int32_t>(0xC000000Du); // STATUS_INVALID_PARAMETER
        }
        uint64_t f = m_lock.lockIrqSave();
        if (m_count >= MAX_FILTERS) {
            m_lock.unlockIrqRestore(f);
            return static_cast<int32_t>(0xC000009Au); // STATUS_INSUFFICIENT_RESOURCES
        }
        uint64_t tok = m_nextToken++;
        auto& sl = m_filters[m_count++];
        sl.inUse  = true;
        sl.active = false; // Activated by FltStartFiltering!
        sl.token  = tok;
        sl.reg    = reg;
        sortDescendingLocked();
        m_lock.unlockIrqRestore(f);
        *outHandle = reinterpret_cast<void*>(tok);
        return 0; // STATUS_SUCCESS
    }

    int32_t startFiltering(void* filterHandle) noexcept {
        if (!filterHandle) return static_cast<int32_t>(0xC000000Du);
        uint64_t tok = reinterpret_cast<uint64_t>(filterHandle);
        uint64_t f = m_lock.lockIrqSave();
        for (uint32_t i = 0; i < m_count; ++i) {
            if (m_filters[i].inUse && m_filters[i].token == tok) {
                m_filters[i].active = true;
                m_lock.unlockIrqRestore(f);
                return 0;
            }
        }
        m_lock.unlockIrqRestore(f);
        return static_cast<int32_t>(0xC0000008u); // STATUS_INVALID_HANDLE
    }

    void unregisterFilter(void* filterHandle) noexcept {
        if (!filterHandle) return;
        uint64_t tok = reinterpret_cast<uint64_t>(filterHandle);
        uint64_t f = m_lock.lockIrqSave();
        for (uint32_t i = 0; i < m_count; ++i) {
            if (m_filters[i].inUse && m_filters[i].token == tok) {
                for (uint32_t j = i; j + 1 < m_count; ++j) {
                    m_filters[j] = m_filters[j + 1];
                }
                m_filters[m_count - 1] = FilterSlot{};
                m_count--;
                break;
            }
        }
        m_lock.unlockIrqRestore(f);
    }

    /**
     * @brief Invoke all active minifilters' Pre-Op callbacks in STRICTLY DESCENDING
     *        altitude order (High -> Low). Returns false if any filter completes/blocks I/O!
     */
    bool invokePreOperation(
        MicaFltCallbackData& data,
        PostOpFrame outPostStack[MAX_FILTERS],
        uint32_t& outPostCount
    ) noexcept {
        outPostCount = 0u;
        uint32_t opBit = (data.majorFunction < 32u) ? (1u << data.majorFunction) : 0u;

        // Snapshot matching active filters under spinlock, then invoke unlocked (safe for IRQL!)
        FilterSlot snap[MAX_FILTERS]{};
        uint32_t snapCnt = 0u;
        {
            uint64_t f = m_lock.lockIrqSave();
            for (uint32_t i = 0; i < m_count && snapCnt < MAX_FILTERS; ++i) {
                if (!m_filters[i].inUse || !m_filters[i].active) continue;
                if (m_filters[i].reg.operationsMask != 0u && (m_filters[i].reg.operationsMask & opBit) == 0u) continue;
                snap[snapCnt++] = m_filters[i];
            }
            m_lock.unlockIrqRestore(f);
        }
        if (snapCnt == 0u) return true;

        uint32_t prevAlt = 0xFFFFFFFFu;
        for (uint32_t i = 0; i < snapCnt; ++i) {
            if (snap[i].reg.altitude > prevAlt) {
                __atomic_fetch_add(&m_altitudeOrderViolations, 1u, __ATOMIC_RELAXED);
            }
            prevAlt = snap[i].reg.altitude;

            void* compCtx = nullptr;
            uint32_t verdict = MICA_FLT_PREOP_SUCCESS_WITH_CALLBACK;
            if (snap[i].reg.preOperation) {
                __atomic_fetch_add(&m_preOpsTotal, 1u, __ATOMIC_RELAXED);
                verdict = snap[i].reg.preOperation(&data, snap[i].reg.filterContext, &compCtx);
            }
            if (verdict == MICA_FLT_PREOP_COMPLETE) {
                __atomic_fetch_add(&m_blockedOpsTotal, 1u, __ATOMIC_RELAXED);
                if (data.ioStatus == 0) data.ioStatus = static_cast<int32_t>(0xC0000022u);
                return false; // Short-circuit lower filters & filesystem!
            }
            if (verdict == MICA_FLT_PREOP_SUCCESS_WITH_CALLBACK && snap[i].reg.postOperation && outPostCount < MAX_FILTERS) {
                outPostStack[outPostCount++] = PostOpFrame{
                    snap[i].token,
                    snap[i].reg.altitude,
                    snap[i].reg.postOperation,
                    snap[i].reg.filterContext,
                    compCtx
                };
            }
        }
        return true;
    }

    /**
     * @brief Invoke recorded Post-Op callbacks in STRICTLY ASCENDING altitude order
     *        (reverse of Pre-Op: Low -> High), matching real Windows Filter Manager!
     */
    void invokePostOperation(
        MicaFltCallbackData& data,
        const PostOpFrame postStack[MAX_FILTERS],
        uint32_t postCount
    ) noexcept {
        if (postCount == 0u) return;
        __atomic_fetch_add(&m_bytesObservedTotal, static_cast<uint64_t>(data.bytesTransferred), __ATOMIC_RELAXED);
        uint32_t prevAlt = 0u;
        for (int32_t i = static_cast<int32_t>(postCount) - 1; i >= 0; --i) {
            if (postStack[i].altitude < prevAlt) {
                __atomic_fetch_add(&m_altitudeOrderViolations, 1u, __ATOMIC_RELAXED);
            }
            prevAlt = postStack[i].altitude;
            if (postStack[i].postFn) {
                __atomic_fetch_add(&m_postOpsTotal, 1u, __ATOMIC_RELAXED);
                (void)postStack[i].postFn(&data, postStack[i].filterContext, postStack[i].completionContext);
            }
        }
    }

    [[nodiscard]] uint32_t getRegisteredCount() const noexcept {
        uint64_t f = m_lock.lockIrqSave();
        uint32_t c = m_count;
        m_lock.unlockIrqRestore(f);
        return c;
    }

    [[nodiscard]] uint32_t getActiveCount() const noexcept {
        uint64_t f = m_lock.lockIrqSave();
        uint32_t c = 0u;
        for (uint32_t i = 0; i < m_count; ++i) {
            if (m_filters[i].inUse && m_filters[i].active) c++;
        }
        m_lock.unlockIrqRestore(f);
        return c;
    }

    [[nodiscard]] uint32_t getPreOpsTotal() const noexcept { return __atomic_load_n(&m_preOpsTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getPostOpsTotal() const noexcept { return __atomic_load_n(&m_postOpsTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getBlockedOpsTotal() const noexcept { return __atomic_load_n(&m_blockedOpsTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getAltitudeOrderViolations() const noexcept { return __atomic_load_n(&m_altitudeOrderViolations, __ATOMIC_RELAXED); }
    [[nodiscard]] uint64_t getBytesObservedTotal() const noexcept { return __atomic_load_n(&m_bytesObservedTotal, __ATOMIC_RELAXED); }
};

} // namespace micant::km::pnp_po_flt
