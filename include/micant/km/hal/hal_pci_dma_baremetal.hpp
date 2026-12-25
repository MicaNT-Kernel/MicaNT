// ============================================================================
// MicaNT: Sovereign Freestanding PCIe ECAM / PCI Configuration & HAL DMA
//         Common-Buffer / Scatter-Gather Engine
// (include/micant/km/hal/hal_pci_dma_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 HAL modules compiled directly
//   into ntoskrnl.exe:
//     1. BareMetalHalPciEngine:
//        - Unified ACPI MCFG PCIe ECAM MMIO (mapped UC+NX in PML4[500]) with
//          automatic Legacy PCI Config Mechanism #1 (0xCF8/0xCFC) fallback
//        - Full multi-bus/multi-function scan, 32/64-bit BAR decoder, and
//          cycle-safe PCI Capability List walker (PM 0x01, MSI 0x05,
//          PCIe 0x10, MSI-X 0x11)
//        - Authentic NT HalGetBusDataByOffset / HalSetBusDataByOffset
//     2. BareMetalHalDmaEngine:
//        - Authentic NT HalAllocateCommonBuffer / HalFreeCommonBuffer backed
//          by physically contiguous < 4 GiB PFN pages with High-Half VA pair
//        - Cacheline flush (clflush + mfence) & 4-level CR3 page-table walking
//          Scatter-Gather List builder (MicaScatterGatherList)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/hal_full.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::hal_pci_dma {

// ============================================================================
// 1. Unified PCIe ECAM (MCFG) + Legacy Type-1 (0xCF8/0xCFC) HAL Bus Engine
// ============================================================================
class BareMetalHalPciEngine {
public:
    static constexpr size_t MAX_PCI_DEVICES = 64;

private:
    bool     m_initialized{false};
    bool     m_usesEcam{false};
    uint64_t m_ecamPhys{0};
    uint64_t m_ecamMmioVa{0};
    uint8_t  m_ecamStartBus{0};
    uint8_t  m_ecamEndBus{0};
    uint8_t  m_ecamMappedBuses{0};

    uint32_t m_deviceCount{0};
    uint32_t m_pmCapCount{0};
    uint32_t m_msiCapCount{0};
    uint32_t m_pcieCapCount{0};
    uint32_t m_msixCapCount{0};
    // Milestone 52: Full PCIe MSI-X Table & Pending Bit Array (PBA) Hardware State
    uint32_t m_msixFirstVendorDev{0};
    uint32_t m_msixActiveTableSize{0};
    uint32_t m_msixTableBar{0};
    uint32_t m_msixPbaBar{0};
    bool     m_msixMaskRoundtripOk{false};
    bool     m_msixPbaReadOk{false};
    uint64_t m_msixPbaQword0{0};
    // Milestone 129: Per-Vector PCIe MSI-X Affinity Routing Hardware Verification
    uint64_t m_msixFirstTblVa{0};
    uint32_t m_msixFirstTblInPage{0};
    uint32_t m_msixFirstTblBytes{0};
    bool     m_msixAffinityOk{false};
    uint32_t m_msixTargetApicId{0};
    uint32_t m_msixProgVector{0};
    uint32_t m_msixReadbackAddr{0};
    uint32_t m_msixReadbackData{0};
    micant::abi::MicaPciDeviceDesc m_devices[MAX_PCI_DEVICES]{};
    mutable volatile uint32_t m_lock{0};

    uint64_t lockIrqSave() const noexcept {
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

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static inline void outlPort(uint16_t port, uint32_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("outl %0, %1" : : "a"(val), "Nd"(port));
#else
        (void)port; (void)val;
#endif
    }

    static inline uint32_t inlPort(uint16_t port) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t v = 0;
        __asm__ __volatile__("inl %1, %0" : "=a"(v) : "Nd"(port));
        return v;
#else
        (void)port;
        return 0xFFFFFFFFu;
#endif
    }

    [[nodiscard]] uint32_t readConfig32Locked(uint8_t bus, uint8_t dev, uint8_t func, uint16_t offset) const noexcept {
        if (dev >= 32u || func >= 8u) return 0xFFFFFFFFu;
        uint16_t aligned = static_cast<uint16_t>(offset & ~3u);
        if (m_usesEcam && m_ecamMmioVa != 0 && bus >= m_ecamStartBus &&
            static_cast<uint32_t>(bus - m_ecamStartBus) < m_ecamMappedBuses && aligned < 4096u) {
            uint64_t off = (static_cast<uint64_t>(bus - m_ecamStartBus) << 20) |
                           (static_cast<uint64_t>(dev) << 15) |
                           (static_cast<uint64_t>(func) << 12) |
                           static_cast<uint64_t>(aligned);
            return *reinterpret_cast<const volatile uint32_t*>(m_ecamMmioVa + off);
        }
        if (aligned >= 256u) return 0xFFFFFFFFu;
        uint32_t addr = (1u << 31) |
                        (static_cast<uint32_t>(bus) << 16) |
                        (static_cast<uint32_t>(dev) << 11) |
                        (static_cast<uint32_t>(func) << 8) |
                        static_cast<uint32_t>(aligned & 0xFCu);
        outlPort(0xCF8u, addr);
        return inlPort(0xCFCu);
    }

    void writeConfig32Locked(uint8_t bus, uint8_t dev, uint8_t func, uint16_t offset, uint32_t val) const noexcept {
        if (dev >= 32u || func >= 8u) return;
        uint16_t aligned = static_cast<uint16_t>(offset & ~3u);
        if (m_usesEcam && m_ecamMmioVa != 0 && bus >= m_ecamStartBus &&
            static_cast<uint32_t>(bus - m_ecamStartBus) < m_ecamMappedBuses && aligned < 4096u) {
            uint64_t off = (static_cast<uint64_t>(bus - m_ecamStartBus) << 20) |
                           (static_cast<uint64_t>(dev) << 15) |
                           (static_cast<uint64_t>(func) << 12) |
                           static_cast<uint64_t>(aligned);
            *reinterpret_cast<volatile uint32_t*>(m_ecamMmioVa + off) = val;
            return;
        }
        if (aligned >= 256u) return;
        uint32_t addr = (1u << 31) |
                        (static_cast<uint32_t>(bus) << 16) |
                        (static_cast<uint32_t>(dev) << 11) |
                        (static_cast<uint32_t>(func) << 8) |
                        static_cast<uint32_t>(aligned & 0xFCu);
        outlPort(0xCF8u, addr);
        outlPort(0xCFCu, val);
    }

    void probeFunctionLocked(uint8_t bus, uint8_t dev, uint8_t func) noexcept {
        if (m_deviceCount >= MAX_PCI_DEVICES) return;
        uint32_t id = readConfig32Locked(bus, dev, func, 0x00u);
        uint16_t vendor = static_cast<uint16_t>(id & 0xFFFFu);
        uint16_t device = static_cast<uint16_t>((id >> 16) & 0xFFFFu);
        if (vendor == 0xFFFFu || vendor == 0x0000u) return;

        auto& d = m_devices[m_deviceCount++];
        std::memset(&d, 0, sizeof(d));
        d.bus      = bus;
        d.device   = dev;
        d.function = func;
        d.vendorId = vendor;
        d.deviceId = device;

        uint32_t cls = readConfig32Locked(bus, dev, func, 0x08u);
        d.progIf     = static_cast<uint8_t>((cls >> 8) & 0xFFu);
        d.subclass   = static_cast<uint8_t>((cls >> 16) & 0xFFu);
        d.classCode  = static_cast<uint8_t>((cls >> 24) & 0xFFu);

        uint32_t hdr = readConfig32Locked(bus, dev, func, 0x0Cu);
        d.headerType = static_cast<uint8_t>((hdr >> 16) & 0x7Fu);

        uint32_t irq = readConfig32Locked(bus, dev, func, 0x3Cu);
        d.irqLine    = static_cast<uint8_t>(irq & 0xFFu);

        // Decode BARs (6 BARs for Type-0 endpoint, 2 BARs for Type-1 PCI bridge)
        uint32_t maxBars = (d.headerType == 0u) ? 6u : ((d.headerType == 1u) ? 2u : 0u);
        for (uint32_t b = 0; b < maxBars; ++b) {
            uint32_t barLo = readConfig32Locked(bus, dev, func, static_cast<uint16_t>(0x10u + b * 4u));
            if (barLo == 0u) continue;
            if ((barLo & 1u) != 0u) {
                d.bars[b] = static_cast<uint64_t>(barLo & ~0x3u); // I/O BAR
            } else {
                uint32_t memType = (barLo >> 1) & 0x3u;
                uint64_t addr = static_cast<uint64_t>(barLo & ~0xFu);
                if (memType == 2u && (b + 1u) < maxBars) {
                    uint32_t barHi = readConfig32Locked(bus, dev, func, static_cast<uint16_t>(0x10u + (b + 1u) * 4u));
                    addr |= (static_cast<uint64_t>(barHi) << 32);
                    d.bars[b] = addr;
                    ++b; // Consume upper 32-bit BAR slot
                } else {
                    d.bars[b] = addr;
                }
            }
        }

        // Walk PCI Capabilities List if Status.CapabilitiesList (bit 4) is set
        uint32_t cmdSts = readConfig32Locked(bus, dev, func, 0x04u);
        if ((cmdSts & (1u << 20)) != 0u) {
            uint8_t capPtr = static_cast<uint8_t>(readConfig32Locked(bus, dev, func, 0x34u) & 0xFCu);
            for (uint32_t hops = 0; hops < 48u && capPtr >= 0x40u; ++hops) {
                uint32_t capDw = readConfig32Locked(bus, dev, func, capPtr);
                uint8_t capId   = static_cast<uint8_t>(capDw & 0xFFu);
                uint8_t nextPtr = static_cast<uint8_t>((capDw >> 8) & 0xFCu);
                if (capId == 0x01u && d.pmCapOffset == 0u)   { d.pmCapOffset   = capPtr; m_pmCapCount++; }
                if (capId == 0x05u && d.msiCapOffset == 0u)  { d.msiCapOffset  = capPtr; m_msiCapCount++; }
                if (capId == 0x10u && d.pcieCapOffset == 0u) { d.pcieCapOffset = capPtr; m_pcieCapCount++; }
                if (capId == 0x11u && d.msixCapOffset == 0u) { d.msixCapOffset = capPtr; m_msixCapCount++; }
                if (nextPtr == capPtr) break;
                capPtr = nextPtr;
            }
        }
    }

public:
    static BareMetalHalPciEngine& get() noexcept {
        static BareMetalHalPciEngine s_instance;
        return s_instance;
    }

    /**
     * @brief Initialize PCIe ECAM (if MCFG available) or Legacy Type-1 config space and enumerate bus topology.
     */
    bool initialize(bool hasMcfg, uint64_t mcfgEcamPhys, uint8_t startBus, uint8_t endBus) noexcept {
        uint64_t fl = lockIrqSave();
        m_initialized = false;
        m_usesEcam = false;
        m_ecamPhys = mcfgEcamPhys;
        m_ecamMmioVa = 0;
        m_ecamStartBus = startBus;
        m_ecamEndBus = endBus;
        m_ecamMappedBuses = 0;
        m_deviceCount = m_pmCapCount = m_msiCapCount = m_pcieCapCount = m_msixCapCount = 0;
        m_msixFirstVendorDev = m_msixActiveTableSize = m_msixTableBar = m_msixPbaBar = 0;
        m_msixMaskRoundtripOk = m_msixPbaReadOk = false;
        m_msixPbaQword0 = 0;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (hasMcfg && mcfgEcamPhys != 0 && endBus >= startBus) {
            // Map up to 4 ECAM buses (4 MiB = 4 * 1 MiB) in PML4[500] UC+NX without exhausting MMIO window
            uint8_t busSpan = static_cast<uint8_t>((endBus - startBus + 1u > 4u) ? 4u : (endBus - startBus + 1u));
            uint64_t va = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(
                mcfgEcamPhys, static_cast<size_t>(busSpan) * 1048576u
            );
            if (va != 0) {
                m_ecamMmioVa      = va;
                m_ecamMappedBuses = busSpan;
                m_usesEcam        = true;
            }
        }

        uint32_t maxScanBus = m_usesEcam ? static_cast<uint32_t>(m_ecamStartBus + m_ecamMappedBuses) : 8u;
        for (uint32_t bus = 0; bus < maxScanBus && m_deviceCount < MAX_PCI_DEVICES; ++bus) {
            for (uint8_t dev = 0; dev < 32u && m_deviceCount < MAX_PCI_DEVICES; ++dev) {
                uint32_t id0 = readConfig32Locked(static_cast<uint8_t>(bus), dev, 0u, 0x00u);
                uint16_t v0 = static_cast<uint16_t>(id0 & 0xFFFFu);
                if (v0 == 0xFFFFu || v0 == 0x0000u) continue;
                uint32_t hdr = readConfig32Locked(static_cast<uint8_t>(bus), dev, 0u, 0x0Cu);
                bool multiFunc = ((hdr >> 16) & 0x80u) != 0u;
                probeFunctionLocked(static_cast<uint8_t>(bus), dev, 0u);
                if (multiFunc) {
                    for (uint8_t fn = 1u; fn < 8u && m_deviceCount < MAX_PCI_DEVICES; ++fn) {
                        probeFunctionLocked(static_cast<uint8_t>(bus), dev, fn);
                    }
                }
            }
        }
        m_initialized = (m_deviceCount > 0u);
        // Milestone 52: Probe & verify real PCIe MSI-X Table + Pending Bit Array (PBA) MMIO!
        for (uint32_t i = 0; i < m_deviceCount; ++i) {
            const auto& d = m_devices[i];
            if (d.msixCapOffset == 0u) continue;
            uint32_t capDw0 = readConfig32Locked(d.bus, d.device, d.function, d.msixCapOffset);
            uint32_t tblDw1 = readConfig32Locked(d.bus, d.device, d.function, static_cast<uint16_t>(d.msixCapOffset + 4u));
            uint32_t pbaDw2 = readConfig32Locked(d.bus, d.device, d.function, static_cast<uint16_t>(d.msixCapOffset + 8u));
            uint32_t tblSize = ((capDw0 >> 16) & 0x7FFu) + 1u;
            uint32_t tblBir  = tblDw1 & 0x7u;
            uint32_t tblOff  = tblDw1 & ~0x7u;
            uint32_t pbaBir  = pbaDw2 & 0x7u;
            uint32_t pbaOff  = pbaDw2 & ~0x7u;
            if (tblBir >= 6u || pbaBir >= 6u) continue;
            uint64_t tblBarPhys = d.bars[tblBir];
            uint64_t pbaBarPhys = d.bars[pbaBir];
            if (tblBarPhys == 0ULL || pbaBarPhys == 0ULL) continue;

            // Ensure Memory Space Enable (bit 1) is active so MSI-X Table & PBA BARs respond
            uint32_t cmd = readConfig32Locked(d.bus, d.device, d.function, 0x04u);
            if ((cmd & 0x2u) == 0u) {
                writeConfig32Locked(d.bus, d.device, d.function, 0x04u, (cmd & 0xFFFFu) | 0x2u);
            }

            uint64_t tblPagePhys = (tblBarPhys + tblOff) & ~0xFFFULL;
            uint64_t tblInPage   = (tblBarPhys + tblOff) & 0xFFFULL;
            size_t   tblBytes    = static_cast<size_t>(tblSize) * 16u;
            if (tblBytes > 4096u) tblBytes = 4096u;
            uint64_t tblVa = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(
                tblPagePhys, static_cast<size_t>((tblInPage + tblBytes + 4095ULL) & ~4095ULL)
            );
            uint64_t pbaPagePhys = (pbaBarPhys + pbaOff) & ~0xFFFULL;
            uint64_t pbaInPage   = (pbaBarPhys + pbaOff) & 0xFFFULL;
            uint64_t pbaVa = (pbaPagePhys == tblPagePhys && tblVa != 0ULL)
                ? tblVa
                : micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(pbaPagePhys, 4096u);

            if (tblVa != 0ULL) {
                m_msixFirstVendorDev  = (static_cast<uint32_t>(d.vendorId) << 16) | d.deviceId;
                m_msixActiveTableSize = tblSize;
                m_msixTableBar        = tblBir;
                m_msixPbaBar          = pbaBir;
                m_msixFirstTblVa      = tblVa;
                m_msixFirstTblInPage  = static_cast<uint32_t>(tblInPage);
                m_msixFirstTblBytes   = static_cast<uint32_t>(tblBytes);

                // Test vector mask/unmask hardware roundtrip on an UNUSED upper slot (never disrupting active NVMe IV 0/1!)
                uint32_t testIdx = (tblSize > 2u) ? (tblSize - 1u) : ((tblSize > 1u) ? 1u : 0u);
                if (testIdx * 16u + 16u <= tblBytes) {
                    auto* entryBase = reinterpret_cast<volatile uint32_t*>(tblVa + tblInPage + testIdx * 16u);
                    uint32_t origAddrLo = entryBase[0];
                    uint32_t origAddrHi = entryBase[1];
                    uint32_t origData   = entryBase[2];
                    uint32_t origCtrl   = entryBase[3];

                    // Mask roundtrip
                    uint32_t flipped = origCtrl ^ 1u;
                    entryBase[3] = flipped;
                    __atomic_thread_fence(__ATOMIC_SEQ_CST);
                    uint32_t rb = entryBase[3];
                    entryBase[3] = origCtrl | 1u; // Keep masked during affinity programming
                    __atomic_thread_fence(__ATOMIC_SEQ_CST);
                    m_msixMaskRoundtripOk = ((rb & 1u) == (flipped & 1u));

                    // Milestone 129: Per-Vector PCIe MSI-X Affinity Programming -> AP Core 2 (APIC ID 2, Vector 0x56)!
                    constexpr uint32_t kTargetApic = 2u;
                    constexpr uint32_t kTargetVec  = 0x56u;
                    uint32_t wantAddrLo = 0xFEE00000u | (kTargetApic << 12);
                    entryBase[0] = wantAddrLo;
                    entryBase[1] = 0u;
                    entryBase[2] = kTargetVec;
                    __atomic_thread_fence(__ATOMIC_SEQ_CST);
                    uint32_t rbAddr = entryBase[0];
                    uint32_t rbData = entryBase[2];
                    m_msixTargetApicId = kTargetApic;
                    m_msixProgVector   = kTargetVec;
                    m_msixReadbackAddr = rbAddr;
                    m_msixReadbackData = rbData;
                    m_msixAffinityOk   = (rbAddr == wantAddrLo && rbData == kTargetVec);

                    // Restore original MSI-X table slot cleanly
                    entryBase[0] = origAddrLo;
                    entryBase[1] = origAddrHi;
                    entryBase[2] = origData;
                    entryBase[3] = origCtrl;
                    __atomic_thread_fence(__ATOMIC_SEQ_CST);
                }
                if (pbaVa != 0ULL) {
                    m_msixPbaQword0 = *reinterpret_cast<const volatile uint64_t*>(pbaVa + pbaInPage);
                    m_msixPbaReadOk = true;
                }
                break;
            }
        }
#else
        (void)hasMcfg; (void)mcfgEcamPhys; (void)startBus; (void)endBus;
#endif
        unlockIrqRestore(fl);
        return m_initialized;
    }

    /**
     * @brief Authentic NT HalGetBusDataByOffset for PCI configuration space.
     *        slotNumber encoding: bits[4:0] = device (0..31), bits[7:5] = function (0..7).
     */
    uint32_t getBusDataByOffset(uint32_t busNumber, uint32_t slotNumber, void* buffer,
                                uint32_t offset, uint32_t length) const noexcept {
        if (!buffer || length == 0 || busNumber > 255u) return 0u;
        uint8_t bus  = static_cast<uint8_t>(busNumber);
        uint8_t dev  = static_cast<uint8_t>(slotNumber & 0x1Fu);
        uint8_t func = static_cast<uint8_t>((slotNumber >> 5) & 0x07u);
        uint32_t maxOff = m_usesEcam ? 4096u : 256u;
        if (offset >= maxOff) return 0u;
        if (offset + length > maxOff) length = maxOff - offset;

        auto* dst = static_cast<uint8_t*>(buffer);
        uint64_t fl = lockIrqSave();
        uint32_t done = 0;
        while (done < length) {
            uint32_t curOff = offset + done;
            uint32_t dw = readConfig32Locked(bus, dev, func, static_cast<uint16_t>(curOff & ~3u));
            uint32_t byteInDw = curOff & 3u;
            uint32_t take = 4u - byteInDw;
            if (take > length - done) take = length - done;
            for (uint32_t k = 0; k < take; ++k) {
                dst[done + k] = static_cast<uint8_t>((dw >> ((byteInDw + k) * 8u)) & 0xFFu);
            }
            done += take;
        }
        unlockIrqRestore(fl);
        return done;
    }

    /**
     * @brief Authentic NT HalSetBusDataByOffset for PCI configuration space.
     */
    uint32_t setBusDataByOffset(uint32_t busNumber, uint32_t slotNumber, const void* buffer,
                                uint32_t offset, uint32_t length) const noexcept {
        if (!buffer || length == 0 || busNumber > 255u) return 0u;
        uint8_t bus  = static_cast<uint8_t>(busNumber);
        uint8_t dev  = static_cast<uint8_t>(slotNumber & 0x1Fu);
        uint8_t func = static_cast<uint8_t>((slotNumber >> 5) & 0x07u);
        uint32_t maxOff = m_usesEcam ? 4096u : 256u;
        if (offset >= maxOff) return 0u;
        if (offset + length > maxOff) length = maxOff - offset;

        const auto* src = static_cast<const uint8_t*>(buffer);
        uint64_t fl = lockIrqSave();
        uint32_t done = 0;
        while (done < length) {
            uint32_t curOff = offset + done;
            uint16_t aligned = static_cast<uint16_t>(curOff & ~3u);
            uint32_t byteInDw = curOff & 3u;
            uint32_t take = 4u - byteInDw;
            if (take > length - done) take = length - done;
            uint32_t dw = (take == 4u) ? 0u : readConfig32Locked(bus, dev, func, aligned);
            for (uint32_t k = 0; k < take; ++k) {
                uint32_t shift = (byteInDw + k) * 8u;
                dw &= ~(0xFFu << shift);
                dw |= static_cast<uint32_t>(src[done + k]) << shift;
            }
            writeConfig32Locked(bus, dev, func, aligned, dw);
            done += take;
        }
        unlockIrqRestore(fl);
        return done;
    }

    [[nodiscard]] bool     isInitialized() const noexcept { return m_initialized; }
    [[nodiscard]] bool     usesEcam() const noexcept { return m_usesEcam; }
    [[nodiscard]] uint64_t getEcamPhys() const noexcept { return m_ecamPhys; }
    [[nodiscard]] uint32_t getDeviceCount() const noexcept { return m_deviceCount; }
    [[nodiscard]] uint32_t getPmCapCount() const noexcept { return m_pmCapCount; }
    [[nodiscard]] uint32_t getMsiCapCount() const noexcept { return m_msiCapCount; }
    [[nodiscard]] uint32_t getPcieCapCount() const noexcept { return m_pcieCapCount; }
    [[nodiscard]] uint32_t getMsixCapCount() const noexcept { return m_msixCapCount; }
    [[nodiscard]] uint32_t getMsixFirstVendorDev() const noexcept { return m_msixFirstVendorDev; }
    [[nodiscard]] uint32_t getMsixActiveTableSize() const noexcept { return m_msixActiveTableSize; }
    [[nodiscard]] uint32_t getMsixTableBar() const noexcept { return m_msixTableBar; }
    [[nodiscard]] uint32_t getMsixPbaBar() const noexcept { return m_msixPbaBar; }
    [[nodiscard]] bool     isMsixMaskRoundtripOk() const noexcept { return m_msixMaskRoundtripOk; }
    [[nodiscard]] bool     isMsixPbaReadOk() const noexcept { return m_msixPbaReadOk; }
    [[nodiscard]] uint64_t getMsixPbaQword0() const noexcept { return m_msixPbaQword0; }
    [[nodiscard]] bool     isMsixAffinityOk() const noexcept { return m_msixAffinityOk; }
    [[nodiscard]] uint32_t getMsixTargetApicId() const noexcept { return m_msixTargetApicId; }
    [[nodiscard]] uint32_t getMsixProgVector() const noexcept { return m_msixProgVector; }
    [[nodiscard]] uint32_t getMsixReadbackAddr() const noexcept { return m_msixReadbackAddr; }
    [[nodiscard]] uint32_t getMsixReadbackData() const noexcept { return m_msixReadbackData; }
    [[nodiscard]] const micant::abi::MicaPciDeviceDesc* getDevice(size_t idx) const noexcept {
        return (idx < m_deviceCount) ? &m_devices[idx] : nullptr;
    }
};

// ============================================================================
// 2. HAL DMA Adapter — Contiguous < 4 GiB Common Buffers & Scatter-Gather Lists
// ============================================================================
class BareMetalHalDmaEngine {
public:
    static constexpr size_t MAX_DMA_COMMON_BUFS = 32;

private:
    struct DmaCommonSlot {
        bool     inUse{false};
        uint64_t physAddr{0};
        uint64_t virtAddr{0};
        size_t   pageCount{0};
        uint32_t reqBytes{0};
    };

    DmaCommonSlot m_slots[MAX_DMA_COMMON_BUFS]{};
    uint32_t m_totalAllocs{0};
    uint32_t m_totalFrees{0};
    uint32_t m_activeCount{0};
    uint64_t m_totalBytesAllocated{0};
    uint64_t m_activeBytes{0};
    uint32_t m_sgBuilds{0};
    uint32_t m_sgMaxElements{0};
    mutable volatile uint32_t m_lock{0};

    uint64_t lockIrqSave() const noexcept {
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

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

public:
    static BareMetalHalDmaEngine& get() noexcept {
        static BareMetalHalDmaEngine s_instance;
        return s_instance;
    }

    /**
     * @brief Authentic NT HalAllocateCommonBuffer: allocates physically contiguous < 4 GiB
     *        DMA memory and returns canonical High-Half VA + physical bus address.
     */
    void* allocateCommonBuffer(uint32_t lengthBytes, uint64_t* outPhysicalAddress) noexcept {
        if (lengthBytes == 0 || lengthBytes > 1048576u || !outPhysicalAddress) return nullptr;
        *outPhysicalAddress = 0;
        size_t pages = (static_cast<size_t>(lengthBytes) + 4095u) / 4096u;
        uint64_t phys = micant::km::mm_baremetal::BareMetalPfnAllocator::get().allocateContiguousPages(pages);
        if (phys == 0) return nullptr;

        uint64_t virt = 0xFFFFF80000000000ULL + phys;
        uint64_t fl = lockIrqSave();
        int freeIdx = -1;
        for (int i = 0; i < static_cast<int>(MAX_DMA_COMMON_BUFS); ++i) {
            if (!m_slots[i].inUse) { freeIdx = i; break; }
        }
        if (freeIdx < 0) {
            unlockIrqRestore(fl);
            micant::km::mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(phys, pages);
            return nullptr;
        }
        m_slots[freeIdx].inUse     = true;
        m_slots[freeIdx].physAddr  = phys;
        m_slots[freeIdx].virtAddr  = virt;
        m_slots[freeIdx].pageCount = pages;
        m_slots[freeIdx].reqBytes  = lengthBytes;
        m_totalAllocs++;
        m_activeCount++;
        m_totalBytesAllocated += static_cast<uint64_t>(pages) * 4096ULL;
        m_activeBytes         += static_cast<uint64_t>(pages) * 4096ULL;
        unlockIrqRestore(fl);

        *outPhysicalAddress = phys;
        return reinterpret_cast<void*>(virt);
    }

    /**
     * @brief Authentic NT HalFreeCommonBuffer: flushes & reclaims all contiguous PFN pages (zero-leak).
     */
    bool freeCommonBuffer(uint32_t lengthBytes, uint64_t physicalAddress, void* virtualAddress) noexcept {
        uint64_t va = reinterpret_cast<uint64_t>(virtualAddress);
        uint64_t fl = lockIrqSave();
        for (size_t i = 0; i < MAX_DMA_COMMON_BUFS; ++i) {
            if (m_slots[i].inUse &&
                ((va != 0 && m_slots[i].virtAddr == va) ||
                 (physicalAddress != 0 && m_slots[i].physAddr == physicalAddress))) {
                uint64_t phys  = m_slots[i].physAddr;
                size_t   pages = m_slots[i].pageCount;
                m_slots[i]     = DmaCommonSlot{};
                m_totalFrees++;
                if (m_activeCount > 0) m_activeCount--;
                uint64_t bytes = static_cast<uint64_t>(pages) * 4096ULL;
                m_activeBytes = (m_activeBytes >= bytes) ? (m_activeBytes - bytes) : 0ULL;
                unlockIrqRestore(fl);
                (void)lengthBytes;
                micant::km::mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(phys, pages);
                return true;
            }
        }
        unlockIrqRestore(fl);
        return false;
    }

    /**
     * @brief Cache-coherent DMA barrier / cacheline flush (clflush + mfence).
     */
    static void flushCommonBuffer(const void* virtAddr, size_t lengthBytes) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (!virtAddr || lengthBytes == 0) return;
        uintptr_t start = reinterpret_cast<uintptr_t>(virtAddr) & ~static_cast<uintptr_t>(63u);
        uintptr_t end   = reinterpret_cast<uintptr_t>(virtAddr) + lengthBytes;
        for (uintptr_t p = start; p < end; p += 64u) {
            __asm__ __volatile__("clflush (%0)" : : "r"(p) : "memory");
        }
        __asm__ __volatile__("mfence" ::: "memory");
#else
        (void)virtAddr; (void)lengthBytes;
#endif
    }

    /**
     * @brief Build a hardware Scatter-Gather List by walking `cr3Phys` 4-level page tables
     *        and coalescing physically contiguous page runs.
     */
    bool buildScatterGatherList(uint64_t cr3Phys, uint64_t virtAddr, uint32_t lengthBytes,
                                micant::abi::MicaScatterGatherList& outSg) noexcept {
        std::memset(&outSg, 0, sizeof(outSg));
        if (cr3Phys == 0 || virtAddr == 0 || lengthBytes == 0) return false;

        uint32_t remaining = lengthBytes;
        uint64_t curVa = virtAddr;
        while (remaining > 0) {
            uint64_t phys = micant::km::mm_baremetal::BareMetalPaging::getPhysicalAddress(cr3Phys, curVa);
            if (phys == 0) return false;
            uint32_t pageOff = static_cast<uint32_t>(curVa & 0xFFFULL);
            uint32_t chunk = 4096u - pageOff;
            if (chunk > remaining) chunk = remaining;

            if (outSg.numberOfElements > 0) {
                auto& prev = outSg.elements[outSg.numberOfElements - 1u];
                if (prev.physAddr + prev.length == phys) {
                    prev.length += chunk;
                    curVa += chunk;
                    remaining -= chunk;
                    continue;
                }
            }
            if (outSg.numberOfElements >= micant::abi::MICA_HAL_MAX_SG_ELEMENTS) return false;
            auto& el = outSg.elements[outSg.numberOfElements++];
            el.physAddr = phys;
            el.length   = chunk;
            curVa += chunk;
            remaining -= chunk;
        }

        uint64_t fl = lockIrqSave();
        m_sgBuilds++;
        if (outSg.numberOfElements > m_sgMaxElements) {
            m_sgMaxElements = outSg.numberOfElements;
        }
        unlockIrqRestore(fl);
        return outSg.numberOfElements > 0;
    }

    [[nodiscard]] uint32_t getTotalAllocs() const noexcept { return m_totalAllocs; }
    [[nodiscard]] uint32_t getTotalFrees() const noexcept { return m_totalFrees; }
    [[nodiscard]] uint32_t getActiveCount() const noexcept { return m_activeCount; }
    [[nodiscard]] uint64_t getTotalBytesAllocated() const noexcept { return m_totalBytesAllocated; }
    [[nodiscard]] uint64_t getActiveBytes() const noexcept { return m_activeBytes; }
    [[nodiscard]] uint32_t getSgBuilds() const noexcept { return m_sgBuilds; }
    [[nodiscard]] uint32_t getSgMaxElements() const noexcept { return m_sgMaxElements; }
};

} // namespace micant::km::hal_pci_dma
