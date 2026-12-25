#pragma once
/**
 * @file net_wlan_bth88_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 Executive for:
 *        - Winsock Extensions Telemetry (mswsock.dll 63rd)
 *        - DHCP Client Lease & Registration Engine (dhcpcsvc.dll 64th, Handle Tag 0x9C)
 *        - Native Wi-Fi 802.11 Engine (wlanapi.dll 65th, Handle Tag 0x98)
 *        - Bluetooth Radios & Devices Engine (bluetoothapis.dll 66th, Handle Tag 0x9A)
 *        (Milestone 88).
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL. Zero Ring-0 FPU/XMM.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/net_wlan_bth88.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::net_wlan_bth88_baremetal {

class BareMetalM88Engine {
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

    static constexpr size_t MAX_DHCP_REGS   = 16u;
    static constexpr size_t MAX_WLAN_CLIENTS = 16u;
    static constexpr size_t MAX_BTH_HANDLES = 24u;

    static constexpr uint8_t BTH_KIND_RADIO    = 1u;
    static constexpr uint8_t BTH_KIND_FIND_RAD = 2u;
    static constexpr uint8_t BTH_KIND_FIND_DEV = 3u;

    struct DhcpRegSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        char     adapter[48];
    };

    struct WlanClientSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t version;
    };

    struct BthHandleSlot {
        bool     inUse;
        uint8_t  kind;       // BTH_KIND_*
        uint8_t  cursor;     // Next index for FindNext*
        uint16_t pad;
        uint64_t handle;
        uint32_t ownerPid;
    };

    static BareMetalM88Engine& get() noexcept {
        static BareMetalM88Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        if (m_initialized) return;
        std::memset(m_dhcpRegs,    0, sizeof(m_dhcpRegs));
        std::memset(m_wlanClients, 0, sizeof(m_wlanClients));
        std::memset(m_bthHandles,  0, sizeof(m_bthHandles));

        m_nextDhcpId = 1u;
        m_nextWlanId = 1u;
        m_nextBthId  = 1u;

        m_mswsockAcceptEx   = 0u;
        m_mswsockTransmit   = 0u;
        m_mswsockConnectEx  = 0u;
        m_mswsockBytesXfer  = 0u;
        m_dhcpParamQueries  = 0u;
        m_dhcpRegsOpened    = 0u;
        m_dhcpRegsActive    = 0u;
        m_dhcpRegsReclaimed = 0u;
        m_wlanClientsOpened = 0u;
        m_wlanClientsActive = 0u;
        m_wlanReclaimed     = 0u;
        m_wlanScansTotal    = 0u;
        m_bthOpened         = 0u;
        m_bthActive         = 0u;
        m_bthReclaimed      = 0u;
        m_bthDiscToggles    = 0u;
        m_bthDiscoverable   = false;
        m_bthConnectable    = true;
        m_apOpsTotal        = 0u;
        m_initialized       = true;
    }

    void noteApOp() noexcept { __atomic_add_fetch(&m_apOpsTotal, 1u, __ATOMIC_RELAXED); }

    // ========================================================================
    // 1. MSWSOCK Telemetry Hooks (mswsock.dll 63rd)
    // ========================================================================

    uint32_t noteMswsockOp(uint32_t op, uint32_t bytesXfer) noexcept {
        IrqTicketGuard g(m_lock);
        if (op == micant::abi::MICA_M88_OP_MSWSOCK_ACCEPTEX)          m_mswsockAcceptEx++;
        else if (op == micant::abi::MICA_M88_OP_MSWSOCK_TRANSMITFILE) m_mswsockTransmit++;
        else if (op == micant::abi::MICA_M88_OP_MSWSOCK_CONNECTEX)    m_mswsockConnectEx++;
        m_mswsockBytesXfer += bytesXfer;
        return 0u;
    }

    // ========================================================================
    // 2. DHCP Client Service Engine (dhcpcsvc.dll 64th, Handle Tag 0x9C000000)
    // ========================================================================

    uint32_t dhcpRequestParam(uint32_t optId, uint8_t* outBuf, uint32_t outCap, uint32_t& outLen) noexcept {
        outLen = 0u;
        IrqTicketGuard g(m_lock);
        m_dhcpParamQueries++;

        if (optId == 1u) { // Subnet Mask: 255.255.255.0
            static constexpr uint8_t kMask[4] = { 255u, 255u, 255u, 0u };
            outLen = 4u;
            if (!outBuf || outCap < 4u) return 234u;
            std::memcpy(outBuf, kMask, 4u);
            return 0u;
        }
        if (optId == 3u) { // Default Router / Gateway: 10.0.2.2 (QEMU SLIRP / MicaNT LAN)
            static constexpr uint8_t kGw[4] = { 10u, 0u, 2u, 2u };
            outLen = 4u;
            if (!outBuf || outCap < 4u) return 234u;
            std::memcpy(outBuf, kGw, 4u);
            return 0u;
        }
        if (optId == 6u) { // DNS Server: 10.0.2.3
            static constexpr uint8_t kDns[4] = { 10u, 0u, 2u, 3u };
            outLen = 4u;
            if (!outBuf || outCap < 4u) return 234u;
            std::memcpy(outBuf, kDns, 4u);
            return 0u;
        }
        if (optId == 15u) { // DNS Domain Name: "micant.local"
            static constexpr char kDom[] = "micant.local";
            outLen = 12u;
            if (!outBuf || outCap < 12u) return 234u;
            std::memcpy(outBuf, kDom, 12u);
            return 0u;
        }
        if (optId == 51u) { // IP Address Lease Time: 86400 sec (big-endian per RFC 2132)
            static constexpr uint8_t kLease[4] = { 0x00u, 0x01u, 0x51u, 0x80u };
            outLen = 4u;
            if (!outBuf || outCap < 4u) return 234u;
            std::memcpy(outBuf, kLease, 4u);
            return 0u;
        }
        return 2u; // ERROR_FILE_NOT_FOUND for unprovisioned option
    }

    uint32_t dhcpRegisterChange(uint32_t pid, const char* adapter, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DHCP_REGS; ++i) {
            if (!m_dhcpRegs[i].inUse) {
                auto& s = m_dhcpRegs[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse    = true;
                s.handle   = micant::abi::MICA_DHCP_HANDLE_TAG | static_cast<uint64_t>(m_nextDhcpId++);
                s.ownerPid = pid;
                copyAscii(s.adapter, (adapter && adapter[0]) ? adapter : "e1000e0", sizeof(s.adapter));
                m_dhcpRegsOpened++;
                m_dhcpRegsActive++;
                outHandle = s.handle;
                return 0u;
            }
        }
        return 8u;
    }

    bool dhcpCloseHandle(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_DHCP_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DHCP_REGS; ++i) {
            if (m_dhcpRegs[i].inUse && m_dhcpRegs[i].handle == handle && (pid == 4u || m_dhcpRegs[i].ownerPid == pid)) {
                std::memset(&m_dhcpRegs[i], 0, sizeof(DhcpRegSlot));
                if (m_dhcpRegsActive > 0u) m_dhcpRegsActive--;
                return true;
            }
        }
        return false;
    }

    // ========================================================================
    // 3. Native Wi-Fi 802.11 Engine (wlanapi.dll 65th, Handle Tag 0x98000000)
    // ========================================================================

    uint32_t wlanOpen(uint32_t pid, uint32_t reqVer, uint32_t& outNegVer, uint64_t& outHandle) noexcept {
        outNegVer = 2u;
        outHandle = 0ULL;
        if (reqVer == 0u || reqVer > 2u) return 87u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_WLAN_CLIENTS; ++i) {
            if (!m_wlanClients[i].inUse) {
                auto& c = m_wlanClients[i];
                std::memset(&c, 0, sizeof(c));
                c.inUse    = true;
                c.handle   = micant::abi::MICA_WLAN_HANDLE_TAG | static_cast<uint64_t>(m_nextWlanId++);
                c.ownerPid = pid;
                c.version  = (reqVer >= 2u) ? 2u : 1u;
                m_wlanClientsOpened++;
                m_wlanClientsActive++;
                outNegVer = c.version;
                outHandle = c.handle;
                return 0u;
            }
        }
        return 8u;
    }

    bool wlanClose(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_WLAN_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_WLAN_CLIENTS; ++i) {
            if (m_wlanClients[i].inUse && m_wlanClients[i].handle == handle && (pid == 4u || m_wlanClients[i].ownerPid == pid)) {
                std::memset(&m_wlanClients[i], 0, sizeof(WlanClientSlot));
                if (m_wlanClientsActive > 0u) m_wlanClientsActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t wlanEnumIf(uint32_t pid, uint64_t handle, uint8_t outGuid[16], char* outDesc, size_t descCap, uint32_t& outState) noexcept {
        IrqTicketGuard g(m_lock);
        if (!findWlanLocked(pid, handle)) return 6u;
        // Canonical deterministic MicaNT Wi-Fi 7 adapter GUID: {88A1F00D-4D49-4341-4E54-574C414E3031}
        static constexpr uint8_t kIfGuid[16] = {
            0x0Du, 0xF0u, 0xA1u, 0x88u, 0x49u, 0x4Du, 0x41u, 0x43u,
            0x4Eu, 0x54u, 0x57u, 0x4Cu, 0x41u, 0x4Eu, 0x30u, 0x31u
        };
        std::memcpy(outGuid, kIfGuid, 16u);
        copyAscii(outDesc, "MicaNT Sovereign Wi-Fi 7 (802.11be) Adapter", descCap);
        outState = 1u; // wlan_interface_state_connected
        return 0u;
    }

    uint32_t wlanGetNet(
        uint32_t pid, uint64_t handle, uint32_t idx,
        char* outProf, size_t profCap, char* outSsid, size_t ssidCap,
        uint32_t& outSignal, uint32_t& outFlags, uint32_t& outTotalCount
    ) noexcept {
        outTotalCount = 2u;
        IrqTicketGuard g(m_lock);
        if (!findWlanLocked(pid, handle)) return 6u;
        if (idx == 0u) {
            copyAscii(outProf, "MicaNT-5G-Sovereign", profCap);
            copyAscii(outSsid, "MicaNT-5G-Sovereign", ssidCap);
            outSignal = 96u;
            outFlags  = 3u; // WLAN_AVAILABLE_NETWORK_CONNECTED | HAS_PROFILE
            return 0u;
        }
        if (idx == 1u) {
            copyAscii(outProf, "MicaNT-Lab-6GHz", profCap);
            copyAscii(outSsid, "MicaNT-Lab-6GHz", ssidCap);
            outSignal = 84u;
            outFlags  = 2u; // HAS_PROFILE
            return 0u;
        }
        return 259u;
    }

    uint32_t wlanScan(uint32_t pid, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        if (!findWlanLocked(pid, handle)) return 6u;
        m_wlanScansTotal++;
        return 0u;
    }

    uint32_t wlanQueryIf(uint32_t pid, uint64_t handle, uint32_t opCode, uint32_t& outVal) noexcept {
        outVal = 0u;
        IrqTicketGuard g(m_lock);
        if (!findWlanLocked(pid, handle)) return 6u;
        if (opCode == 6u) { outVal = 1u;   return 0u; } // wlan_intf_opcode_interface_state -> connected
        if (opCode == 8u) { outVal = 149u; return 0u; } // wlan_intf_opcode_channel_number  -> 5 GHz ch 149
        return 50u; // ERROR_NOT_SUPPORTED
    }

    // ========================================================================
    // 4. Bluetooth Radios & Devices Engine (bluetoothapis.dll 66th, Tag 0x9A)
    // ========================================================================

    uint32_t bthFindFirstRadio(uint32_t pid, uint64_t& outFindH, uint64_t& outRadioH) noexcept {
        outFindH = 0ULL; outRadioH = 0ULL;
        IrqTicketGuard g(m_lock);
        uint64_t hFind = allocBthLocked(pid, BTH_KIND_FIND_RAD, 1u);
        if (hFind == 0ULL) return 8u;
        uint64_t hRad = allocBthLocked(pid, BTH_KIND_RADIO, 0u);
        if (hRad == 0ULL) {
            freeBthLocked(pid, hFind);
            return 8u;
        }
        outFindH  = hFind;
        outRadioH = hRad;
        return 0u;
    }

    uint32_t bthFindNextRadio(uint32_t pid, uint64_t hFind, uint64_t& outRadioH) noexcept {
        outRadioH = 0ULL;
        IrqTicketGuard g(m_lock);
        auto* s = findBthLocked(pid, hFind, BTH_KIND_FIND_RAD);
        if (!s) return 6u;
        return 259u; // ERROR_NO_MORE_ITEMS (1 sovereign BT 5.4 host radio)
    }

    uint32_t bthGetRadioInfo(
        uint32_t pid, uint64_t hRadio,
        uint64_t& outAddr, char* outName, size_t nameCap,
        uint32_t& outClass, uint32_t& outSubMfg
    ) noexcept {
        IrqTicketGuard g(m_lock);
        if (!findBthLocked(pid, hRadio, BTH_KIND_RADIO)) return 6u;
        outAddr   = 0x001A7DDA7113ULL;
        copyAscii(outName, "MicaNT Sovereign BT 5.4", nameCap);
        outClass  = 0x001C0104u; // Desktop computer + Networking/Rendering
        outSubMfg = (0x0002u << 16) | 0x0504u; // Mfg=Intel(0x0002), LmpSub=0x0504
        return 0u;
    }

    uint32_t bthFindFirstDev(
        uint32_t pid, uint64_t& outFindH, uint64_t& outAddr,
        char* outName, size_t nameCap, uint32_t& outClass, uint32_t& outFlags
    ) noexcept {
        outFindH = 0ULL;
        IrqTicketGuard g(m_lock);
        uint64_t hFind = allocBthLocked(pid, BTH_KIND_FIND_DEV, 1u);
        if (hFind == 0ULL) return 8u;
        outFindH = hFind;
        fillDevInfo(0u, outAddr, outName, nameCap, outClass, outFlags);
        return 0u;
    }

    uint32_t bthFindNextDev(
        uint32_t pid, uint64_t hFind, uint64_t& outAddr,
        char* outName, size_t nameCap, uint32_t& outClass, uint32_t& outFlags
    ) noexcept {
        IrqTicketGuard g(m_lock);
        auto* s = findBthLocked(pid, hFind, BTH_KIND_FIND_DEV);
        if (!s) return 6u;
        if (s->cursor >= 2u) return 259u;
        uint8_t idx = s->cursor++;
        fillDevInfo(idx, outAddr, outName, nameCap, outClass, outFlags);
        return 0u;
    }

    uint32_t bthIsDiscoverable(uint32_t pid, uint64_t hRadio, uint32_t& outBool) noexcept {
        IrqTicketGuard g(m_lock);
        if (hRadio != 0ULL && !findBthLocked(pid, hRadio, BTH_KIND_RADIO)) return 6u;
        outBool = m_bthDiscoverable ? 1u : 0u;
        return 0u;
    }

    uint32_t bthIsConnectable(uint32_t pid, uint64_t hRadio, uint32_t& outBool) noexcept {
        IrqTicketGuard g(m_lock);
        if (hRadio != 0ULL && !findBthLocked(pid, hRadio, BTH_KIND_RADIO)) return 6u;
        outBool = m_bthConnectable ? 1u : 0u;
        return 0u;
    }

    uint32_t bthEnableDiscovery(uint32_t pid, uint64_t hRadio, bool enable, uint32_t& outPrev) noexcept {
        IrqTicketGuard g(m_lock);
        if (hRadio != 0ULL && !findBthLocked(pid, hRadio, BTH_KIND_RADIO)) return 6u;
        outPrev = m_bthDiscoverable ? 1u : 0u;
        m_bthDiscoverable = enable;
        m_bthDiscToggles++;
        return 0u;
    }

    bool bthCloseHandle(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_BTH_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        return freeBthLocked(pid, handle);
    }

    // ========================================================================
    // 5. Per-PID 4-Point Exit/Crash Auto-Reclamation & Telemetry
    // ========================================================================

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u || pid == 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DHCP_REGS; ++i) {
            if (m_dhcpRegs[i].inUse && m_dhcpRegs[i].ownerPid == pid) {
                std::memset(&m_dhcpRegs[i], 0, sizeof(DhcpRegSlot));
                if (m_dhcpRegsActive > 0u) m_dhcpRegsActive--;
                m_dhcpRegsReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_WLAN_CLIENTS; ++i) {
            if (m_wlanClients[i].inUse && m_wlanClients[i].ownerPid == pid) {
                std::memset(&m_wlanClients[i], 0, sizeof(WlanClientSlot));
                if (m_wlanClientsActive > 0u) m_wlanClientsActive--;
                m_wlanReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_BTH_HANDLES; ++i) {
            if (m_bthHandles[i].inUse && m_bthHandles[i].ownerPid == pid) {
                std::memset(&m_bthHandles[i], 0, sizeof(BthHandleSlot));
                if (m_bthActive > 0u) m_bthActive--;
                m_bthReclaimed++;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaM88Telemetry& out, uint32_t wdkCalls, uint32_t apiSetCnt) const noexcept {
        std::memset(&out, 0, sizeof(out));
        out.magic                = micant::abi::MICA_M88_MAGIC;
        out.mswsockAcceptExTotal = m_mswsockAcceptEx;
        out.mswsockTransmitTotal = m_mswsockTransmit;
        out.mswsockConnectExTotal = m_mswsockConnectEx;
        out.mswsockBytesXfer     = m_mswsockBytesXfer;
        out.dhcpParamQueries     = m_dhcpParamQueries;
        out.dhcpRegsOpened       = m_dhcpRegsOpened;
        out.dhcpRegsActive       = m_dhcpRegsActive;
        out.dhcpRegsReclaimed    = m_dhcpRegsReclaimed;
        out.wlanClientsOpened    = m_wlanClientsOpened;
        out.wlanClientsActive    = m_wlanClientsActive;
        out.wlanClientsReclaimed = m_wlanReclaimed;
        out.wlanScansTotal       = m_wlanScansTotal;
        out.bthHandlesOpened     = m_bthOpened;
        out.bthHandlesActive     = m_bthActive;
        out.bthHandlesReclaimed  = m_bthReclaimed;
        out.bthDiscoveryToggles  = m_bthDiscToggles;
        out.apOpsTotal           = __atomic_load_n(&m_apOpsTotal, __ATOMIC_ACQUIRE);
        out.wdkAvlBitTimeCalls   = wdkCalls;
        out.wdkExportCount       = 336u;
        out.knownDllCount        = 66u;
        out.apiSetCount          = apiSetCnt;
    }

private:
    static void copyAscii(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static void fillDevInfo(
        uint8_t idx, uint64_t& outAddr, char* outName, size_t nameCap,
        uint32_t& outClass, uint32_t& outFlags
    ) noexcept {
        if (idx == 0u) {
            outAddr  = 0x001A7DDA8801ULL;
            copyAscii(outName, "MicaNT Wireless Controller", nameCap);
            outClass = 0x00002508u; // Peripheral / Gamepad
            outFlags = 0x07u;       // bit0=connected | bit1=remembered | bit2=authenticated
        } else {
            outAddr  = 0x001A7DDA8802ULL;
            copyAscii(outName, "MicaNT Studio Headset", nameCap);
            outClass = 0x00240404u; // Audio / Wearable Headset
            outFlags = 0x06u;       // remembered | authenticated
        }
    }

    WlanClientSlot* findWlanLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_WLAN_CLIENTS; ++i) {
            if (m_wlanClients[i].inUse && m_wlanClients[i].handle == handle && (pid == 4u || m_wlanClients[i].ownerPid == pid)) {
                return &m_wlanClients[i];
            }
        }
        return nullptr;
    }

    uint64_t allocBthLocked(uint32_t pid, uint8_t kind, uint8_t initCursor) noexcept {
        uint64_t subTag = 0ULL;
        if (kind == BTH_KIND_FIND_RAD)      subTag = 0x00800000ULL;
        else if (kind == BTH_KIND_FIND_DEV) subTag = 0x00C00000ULL;
        for (size_t i = 0u; i < MAX_BTH_HANDLES; ++i) {
            if (!m_bthHandles[i].inUse) {
                auto& s = m_bthHandles[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse    = true;
                s.kind     = kind;
                s.cursor   = initCursor;
                s.handle   = micant::abi::MICA_BTH_HANDLE_TAG | subTag | static_cast<uint64_t>(m_nextBthId++);
                s.ownerPid = pid;
                m_bthOpened++;
                m_bthActive++;
                return s.handle;
            }
        }
        return 0ULL;
    }

    BthHandleSlot* findBthLocked(uint32_t pid, uint64_t handle, uint8_t expectedKind) noexcept {
        for (size_t i = 0u; i < MAX_BTH_HANDLES; ++i) {
            if (m_bthHandles[i].inUse && m_bthHandles[i].handle == handle &&
                m_bthHandles[i].kind == expectedKind && (pid == 4u || m_bthHandles[i].ownerPid == pid)) {
                return &m_bthHandles[i];
            }
        }
        return nullptr;
    }

    bool freeBthLocked(uint32_t pid, uint64_t handle) noexcept {
        for (size_t i = 0u; i < MAX_BTH_HANDLES; ++i) {
            if (m_bthHandles[i].inUse && m_bthHandles[i].handle == handle && (pid == 4u || m_bthHandles[i].ownerPid == pid)) {
                std::memset(&m_bthHandles[i], 0, sizeof(BthHandleSlot));
                if (m_bthActive > 0u) m_bthActive--;
                return true;
            }
        }
        return false;
    }

    mutable micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool           m_initialized{false};
    DhcpRegSlot    m_dhcpRegs[MAX_DHCP_REGS]{};
    WlanClientSlot m_wlanClients[MAX_WLAN_CLIENTS]{};
    BthHandleSlot  m_bthHandles[MAX_BTH_HANDLES]{};

    uint32_t m_nextDhcpId{1u};
    uint32_t m_nextWlanId{1u};
    uint32_t m_nextBthId{1u};

    uint32_t m_mswsockAcceptEx{0u};
    uint32_t m_mswsockTransmit{0u};
    uint32_t m_mswsockConnectEx{0u};
    uint32_t m_mswsockBytesXfer{0u};
    uint32_t m_dhcpParamQueries{0u};
    uint32_t m_dhcpRegsOpened{0u};
    uint32_t m_dhcpRegsActive{0u};
    uint32_t m_dhcpRegsReclaimed{0u};
    uint32_t m_wlanClientsOpened{0u};
    uint32_t m_wlanClientsActive{0u};
    uint32_t m_wlanReclaimed{0u};
    uint32_t m_wlanScansTotal{0u};
    uint32_t m_bthOpened{0u};
    uint32_t m_bthActive{0u};
    uint32_t m_bthReclaimed{0u};
    uint32_t m_bthDiscToggles{0u};
    bool     m_bthDiscoverable{false};
    bool     m_bthConnectable{true};
    uint32_t m_apOpsTotal{0u};
};

} // namespace micant::km::net_wlan_bth88_baremetal
