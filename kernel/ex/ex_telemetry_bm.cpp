/**
 * @file ex_telemetry_bm.cpp
 * @brief Freestanding Bare-Metal NT Executive Telemetry & System Information Gatherers (TU 1/7).
 *
 * Extracted from kernel/init/ntoskrnl.cpp in Milestone 74 modularization.
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include "micant/km/core/ntoskrnl_internal.hpp"

namespace micant::kernel {

void HalpFillKprcbTelemetry(micant::abi::MicaKprcbTelemetry& tel) noexcept {
    std::memset(&tel, 0, sizeof(tel));
    auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();

    uint32_t madtCores = hwSmp.getMadtCoreCount();
    tel.onlineCores             = hwSmp.getOnlineCoreCount();
    tel.totalApCr3Dispatches    = mp.getTotalApCr3Dispatches();
    tel.totalApCr3Switches      = mp.getTotalApCr3Switches();
    tel.totalApPreemptions      = mp.getTotalApPreemptions();
    tel.totalRescheduleIpisSent = hwSmp.getTotalRescheduleIpisSent();
    tel.totalSyscallMigrations  = mp.getTotalSyscallMigrations();
    tel.totalCrossCoreMigrations = mp.getTotalCrossCoreMigrations();

    uint32_t rep = (madtCores < micant::abi::MICA_MAX_KPRCB_REPORTED_CPUS)
        ? madtCores : micant::abi::MICA_MAX_KPRCB_REPORTED_CPUS;
    for (uint32_t c = 0; c < rep; ++c) {
        const auto* k = hwSmp.getKpcr(c);
        if (!k) continue;
        auto& dst = tel.cpus[c];
        dst.logicalCoreIdx = k->logicalCoreIdx;
        dst.hardwareApicId = k->hardwareApicId;
        dst.online         = __atomic_load_n(&k->onlineFlag, __ATOMIC_ACQUIRE);
        if (dst.online) tel.activeCoresMask |= (1u << c);
        if (c == 0) {
            const auto* bspProc = mp.getCurrentProcess();
            dst.currentPid            = bspProc ? bspProc->pid : 0u;
            dst.cr3Switches           = mp.getTotalPreemptiveSwitches() + mp.getTotalVoluntaryYields();
            dst.processDispatches     = mp.getTotalProcessesCreated();
            dst.rescheduleIpis        = 0ULL;
            dst.apClockTicks          = mp.getTotalClockTicksInR3();
            dst.apPreemptions         = mp.getTotalPreemptiveSwitches();
            dst.syscallMigrationsToBsp = 0ULL;
            dst.crossCoreMigrations   = __atomic_load_n(&k->prcb.crossCoreMigrations, __ATOMIC_ACQUIRE);
            dst.r3SyscallsHandled     = s_ring3Telemetry.syscallDispatchCount;
        } else {
            dst.currentPid            = __atomic_load_n(&k->prcb.currentPid, __ATOMIC_ACQUIRE);
            dst.cr3Switches           = __atomic_load_n(&k->prcb.cr3Switches, __ATOMIC_ACQUIRE);
            dst.processDispatches     = __atomic_load_n(&k->prcb.processDispatches, __ATOMIC_ACQUIRE);
            dst.rescheduleIpis        = __atomic_load_n(&k->prcb.rescheduleIpisReceived, __ATOMIC_ACQUIRE);
            dst.apClockTicks          = __atomic_load_n(&k->prcb.apClockTicks, __ATOMIC_ACQUIRE);
            dst.apPreemptions         = __atomic_load_n(&k->prcb.apPreemptions, __ATOMIC_ACQUIRE);
            dst.syscallMigrationsToBsp = __atomic_load_n(&k->prcb.syscallMigrationsToBsp, __ATOMIC_ACQUIRE);
            dst.crossCoreMigrations   = __atomic_load_n(&k->prcb.crossCoreMigrations, __ATOMIC_ACQUIRE);
            dst.r3SyscallsHandled     = __atomic_load_n(&k->r3SyscallsHandled, __ATOMIC_ACQUIRE);
        }
    }
}


void HalpFillBootHalSecTelemetry(micant::abi::MicaBootHalSecTelemetry& tel) noexcept {
    std::memset(&tel, 0, sizeof(tel));
    auto& ksec    = micant::km::sec_baremetal::BareMetalKernelSec::get();
    auto& acpi    = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
    auto& ioapic  = micant::km::hal_ioapic::BareMetalIoApicEngine::get();
    auto& rtc     = micant::km::hal_ioapic::BareMetalRtcEngine::get();
    auto& hwSmp   = micant::km::smp_baremetal::BareMetalSmpEngine::get();

    tel.bootSecValid = ksec.isBootSecValid() ? 1u : 0u;
    if (ksec.isBootSecValid()) {
        const auto& bs = ksec.getBootSec();
        tel.kernelImageBase          = bs.kernelImageBase;
        tel.kernelImageSize          = bs.kernelImageSize;
        tel.kaslrSlide               = bs.kaslrSlide;
        tel.smbiosPhys               = bs.smbiosPhys;
        tel.uefiSecureBoot           = bs.uefiSecureBoot;
        tel.uefiSetupMode            = bs.uefiSetupMode;
        tel.entropySourceMask        = bs.entropySourceMask;
        std::memcpy(tel.ntoskrnlSha256, bs.ntoskrnlSha256, 32);
        // Milestone 44: 100% Clean-Room winload.efi High-Half, Ed25519, BCD, Boot-Start & UEFI Runtime
        tel.kernelPhysBase           = bs.kernelPhysBase;
        tel.bootCr3Phys              = bs.bootCr3Phys;
        tel.bootStackGuardVa         = bs.bootStackGuardVa;
        tel.uefiRuntimeServicesVa    = bs.uefiRuntimeServicesVa;
        tel.kernelHighHalfActive     = bs.kernelHighHalfActive;
        tel.ed25519SigVerified       = bs.ed25519SigVerified;
        tel.manifestSha256Matched    = bs.manifestSha256Matched;
        tel.tpm2Present              = bs.tpm2Present;
        tel.tpm2PcrExtended          = bs.tpm2PcrExtended;
        tel.bcdLoaded                = bs.bcdLoaded;
        tel.bcdTimeoutSec            = bs.bcdTimeoutSec;
        tel.bootHivePreloaded        = bs.bootHivePreloaded;
        tel.bootHiveSize             = bs.bootHiveSize;
        tel.bootDriversPreloaded     = bs.bootDriversPreloaded;
        tel.uefiSetVirtualMapOk      = bs.uefiSetVirtualMapOk;
        tel.uefiRuntimeRegionsMapped = bs.uefiRuntimeRegionsMapped;
        std::memcpy(tel.bootLoadOptions, bs.bootLoadOptions, sizeof(tel.bootLoadOptions));
    }
    tel.kernelActualRip       = ksec.getKernelActualRip();
    tel.kernelActualRsp       = ksec.getKernelActualRsp();
    tel.bootStackGuardActive  = ksec.isBootStackGuardActive() ? 1u : 0u;
    tel.uefiPostBootGetTimeOk = ksec.isUefiPostBootGetTimeOk() ? 1u : 0u;
    tel.uefiRuntimeYear       = ksec.getUefiRuntimeYear();
    tel.uefiRuntimeMonth      = ksec.getUefiRuntimeMonth();
    tel.uefiRuntimeDay        = ksec.getUefiRuntimeDay();
    if (acpi.isHpetRunning()) tel.entropySourceMask |= micant::abi::MICA_ENTROPY_HPET;
    if (rtc.getBootFileTime100ns() != 0) tel.entropySourceMask |= micant::abi::MICA_ENTROPY_RTC;

    tel.kernelWxActive       = ksec.isKernelWxActive() ? 1u : 0u;
    tel.kernelCodePagesRx    = ksec.getKernelCodePagesRx();
    tel.kernelRoPagesRNx     = ksec.getKernelRoPagesRNx();
    tel.kernelDataPagesRwNx  = ksec.getKernelDataPagesRwNx();
    tel.idtReadOnlyLocked    = ksec.isIdtReadOnlyLocked() ? 1u : 0u;
    tel.kuserSharedMapped    = ksec.isKuserSharedMapped() ? 1u : 0u;
    tel.idtBaseVa            = ksec.getIdtBaseVa();
    tel.idtPteRaw            = ksec.getIdtPteRaw();
    tel.kuserSharedPteRaw    = ksec.getKuserSharedPteRaw();

    tel.pic8259Masked        = ioapic.isPic8259Masked() ? 1u : 0u;
    tel.ioApicOnline         = ioapic.isOnline() ? 1u : 0u;
    tel.ioApicId             = ioapic.getIoApicId();
    tel.ioApicVersion        = ioapic.getIoApicVersion();
    tel.ioApicMaxRedir       = ioapic.getMaxRedir();
    tel.rtcIrqVector         = micant::hal::idt::VECTOR_RTC_IRQ;
    tel.rtcIrqCount          = rtc.getRtcIrqCount();
    tel.kbdIrqCount          = rtc.getKbdIrqCount();
    tel.rtcYear              = rtc.getYear();
    tel.rtcMonth             = rtc.getMonth();
    tel.rtcDay               = rtc.getDay();
    tel.rtcHour              = rtc.getHour();
    tel.rtcMinute            = rtc.getMinute();
    tel.rtcSecond            = rtc.getSecond();
    tel.acpiHasS5            = acpi.hasS5() ? 1u : 0u;
    tel.acpiS5SlpTypA        = acpi.getS5SlpTypA();
    tel.acpiS5SlpTypB        = acpi.getS5SlpTypB();
    tel.acpiHasResetReg      = acpi.hasResetReg() ? 1u : 0u;
    tel.rtcBootFileTime100ns = rtc.getBootFileTime100ns();

    tel.onlineCores          = hwSmp.getOnlineCoreCount();
    tel.wpCoresMask          = hwSmp.getWpCoresMask();
    tel.nxeCoresMask         = hwSmp.getNxeCoresMask();
    tel.smepCoresMask        = hwSmp.getSmepCoresMask();
    tel.smapCoresMask        = hwSmp.getSmapCoresMask();
    tel.umipCoresMask        = hwSmp.getUmipCoresMask();
    tel.pceLockedCoresMask   = hwSmp.getPceLockedCoresMask();
    tel.dr7CleanCoresMask    = hwSmp.getDr7CleanCoresMask();
    tel.ist123ArmedCoresMask = hwSmp.getIst123ArmedCoresMask();
    tel.specCtrlCoresMask    = hwSmp.getSpecCtrlCoresMask();
    tel.cpuSecurityCaps      = hwSmp.getCpuSecurityCaps();
    tel.csprngBytesGenerated = ksec.getCsprngBytesGenerated();
    tel.apExceptionsDispatched = __atomic_load_n(&micant::km::exc_baremetal::g_apExceptionsDispatched, __ATOMIC_ACQUIRE);
    tel.apExceptionsRecovered  = __atomic_load_n(&micant::km::exc_baremetal::g_apExceptionsRecovered, __ATOMIC_ACQUIRE);
}

void HalpFillHalFullTelemetry(micant::abi::MicaHalFullTelemetry& tel) noexcept {
    std::memset(&tel, 0, sizeof(tel));
    auto& acpi    = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
    auto& pci     = micant::km::hal_pci_dma::BareMetalHalPciEngine::get();
    auto& dma     = micant::km::hal_pci_dma::BareMetalHalDmaEngine::get();
    auto& clk     = micant::km::hal_clock_irq::BareMetalHalClockEngine::get();
    auto& irq     = micant::km::hal_clock_irq::BareMetalHalInterruptController::get();
    auto& rtc     = micant::km::hal_ioapic::BareMetalRtcEngine::get();
    auto& idtEng  = micant::hal::idt::InterruptEngine64::get();

    // 1. ACPI Platform & Power Management
    tel.acpiRevision     = acpi.getAcpiRevision();
    tel.acpiTableCount   = acpi.getTableCount();
    tel.acpiModeEnabled  = acpi.isAcpiModeEnabled() ? 1u : 0u;
    tel.sciIrq           = acpi.getSciIrq();
    tel.sciVector        = micant::hal::idt::VECTOR_ACPI_SCI;
    tel.sciRouted        = irq.isSciRouted() ? 1u : 0u;
    tel.sciIrqCount      = irq.getSciIrqCount();
    tel.pm1aEvtPort      = acpi.getPm1aEvtPort();
    tel.pm1aCntPort      = acpi.getPm1aCntPort();
    tel.pmTimerPort      = acpi.getPmTimerPort();
    tel.pmTimerDelta     = clk.getPmTimerDelta();
    tel.hasDsdt          = acpi.hasDsdt() ? 1u : 0u;
    tel.hasS5            = acpi.hasS5() ? 1u : 0u;
    tel.hasS3            = acpi.hasS3() ? 1u : 0u;
    tel.hasS4            = acpi.hasS4() ? 1u : 0u;
    tel.hasBgrt          = acpi.hasBgrt() ? 1u : 0u;
    tel.hasWaet          = acpi.hasWaet() ? 1u : 0u;
    tel.hasMcfg          = acpi.hasMcfg() ? 1u : 0u;
    tel.hasDmar          = acpi.hasDmar() ? 1u : 0u;
    tel.dmarDrhdCount    = acpi.getDmarDrhdCount();
    tel.hasSrat          = acpi.hasSrat() ? 1u : 0u;
    tel.sratNumaNodes    = acpi.getSratNumaNodes();
    tel.madtCpuCount     = acpi.getMadtCpuCount();
    tel.madtIoApicCount  = acpi.getIoApicCount();
    tel.madtIsoCount     = acpi.getIsoCount();
    tel.madtLapicNmiCount = acpi.getLapicNmiCount();

    // 2. PCI / PCIe ECAM Bus, BARs & Capability Discovery
    tel.pciUsesEcam      = pci.usesEcam() ? 1u : 0u;
    tel.pciDeviceCount   = pci.getDeviceCount();
    tel.pciEcamPhys      = pci.getEcamPhys();
    tel.pciPmCapCount    = pci.getPmCapCount();
    tel.pciMsiCapCount   = pci.getMsiCapCount();
    tel.pciPcieCapCount  = pci.getPcieCapCount();
    tel.pciMsixCapCount  = pci.getMsixCapCount();
    uint32_t snapCount = (tel.pciDeviceCount < micant::abi::MICA_HAL_MAX_PCI_SNAPSHOT)
                         ? tel.pciDeviceCount : micant::abi::MICA_HAL_MAX_PCI_SNAPSHOT;
    for (uint32_t i = 0; i < snapCount; ++i) {
        if (const auto* dev = pci.getDevice(i)) {
            tel.pciDevices[i] = *dev;
        }
    }

    // 3. Multi-Source Calibrated Clocks, Precision Stall & RTC
    tel.hpetFreqHz        = acpi.getHpetFreqHz();
    tel.pmTimerFreqHz     = (acpi.getPmTimerPort() != 0) ? micant::km::acpi_baremetal::ACPI_PM_TIMER_FREQ_HZ : 0ULL;
    tel.tscCalibratedHz   = clk.getTscCalibratedHz();
    tel.lapicCalibratedHz = static_cast<uint64_t>(idtEng.getCalibratedBusHz());
    tel.hasInvariantTsc   = clk.hasInvariantTsc() ? 1u : 0u;
    tel.hasTscDeadline    = clk.hasTscDeadline() ? 1u : 0u;
    tel.stallRequestedUs  = clk.getStallRequestedUs();
    tel.stallMeasuredUs   = clk.getStallMeasuredUs();
    micant::km::hal_clock_irq::BareMetalHalClockEngine::queryRealTimeClock(tel.rtcTime);
    uint64_t nowMonotonicMs = HalpQueryMonotonicMs();
    micant::km::sec_baremetal::BareMetalKernelSec::get().updateKuserSharedDataTick(nowMonotonicMs);
    tel.rtcFileTime100ns  = rtc.getLastFileTime100ns();

    // 4. Multi-I/O APIC & Dynamic KINTERRUPT Vector Allocator
    tel.ioApicOnlineCount   = irq.getIoApicOnlineCount();
    tel.totalGsiCapacity    = irq.getTotalGsiCapacity();
    tel.dynVectorsAllocated = irq.getDynVectorsAllocated();
    tel.dynVectorsFreed     = irq.getDynVectorsFreed();
    tel.dynActiveVectors    = irq.getDynActiveVectors();
    tel.dynIsrFiresTotal    = irq.getDynIsrFiresTotal();
    tel.lastDynVector       = irq.getLastDynVector();
    tel.lastDynIrql         = irq.getLastDynIrql();

    // 5. HAL DMA Adapter Common Buffers (< 4 GiB) & Scatter-Gather Lists
    tel.dmaCommonAllocs        = dma.getTotalAllocs();
    tel.dmaCommonFrees         = dma.getTotalFrees();
    tel.dmaActiveCommonBufs    = dma.getActiveCount();
    tel.dmaSgBuilds            = dma.getSgBuilds();
    tel.dmaSgMaxElements       = dma.getSgMaxElements();
    tel.dmaTotalBytesAllocated = dma.getTotalBytesAllocated();
    tel.dmaActiveBytes         = dma.getActiveBytes();
}


void HalpFillCpuSecurityTelemetry(
    micant::abi::MicaCpuSecurityTelemetry& tel,
    uint64_t callerKernelCr3,
    uint32_t callerMitFlags
) noexcept {
    std::memset(&tel, 0, sizeof(tel));
    auto& cpuSec = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
    auto& ksec   = micant::km::sec_baremetal::BareMetalKernelSec::get();
    auto& hwSmp  = micant::km::smp_baremetal::BareMetalSmpEngine::get();

    // 1. Live Hardware KVA Shadow / KPTI Page-Table Isolation Audit
    cpuSec.auditCallerKptiIsolation(callerKernelCr3, tel);

    // 2. Read-Only GDT + Read-Only IDT + Kernel W^X + Boot Stack Guard
    tel.gdtReadOnlyLocked    = ksec.isGdtReadOnlyLocked() ? 1u : 0u;
    tel.idtReadOnlyLocked    = ksec.isIdtReadOnlyLocked() ? 1u : 0u;
    tel.kernelWxActive       = ksec.isKernelWxActive() ? 1u : 0u;
    tel.bootStackGuardActive = ksec.isBootStackGuardActive() ? 1u : 0u;
    tel.gdtBaseVa            = ksec.getGdtBaseVa();
    tel.gdtPteRaw            = ksec.getGdtPteRaw();
    tel.idtBaseVa            = ksec.getIdtBaseVa();
    tel.idtPteRaw            = ksec.getIdtPteRaw();

    // 3. Per-Core Hardware Protection Masks
    uint32_t online = hwSmp.getOnlineCoreCount();
    tel.onlineCores          = online;
    tel.wpCoresMask          = hwSmp.getWpCoresMask();
    tel.nxeCoresMask         = hwSmp.getNxeCoresMask();
    tel.smepCoresMask        = hwSmp.getSmepCoresMask();
    tel.smapCoresMask        = hwSmp.getSmapCoresMask();
    tel.umipCoresMask        = hwSmp.getUmipCoresMask();
    tel.pceLockedCoresMask   = hwSmp.getPceLockedCoresMask();
    tel.dr7CleanCoresMask    = hwSmp.getDr7CleanCoresMask();
    tel.ist123ArmedCoresMask = hwSmp.getIst123ArmedCoresMask();
    tel.fsgsbaseCoresMask    = hwSmp.getFsGsBaseCoresMask();
    tel.osxsaveCoresMask     = hwSmp.getOsXsaveCoresMask();
    tel.pkeCoresMask         = hwSmp.getPkeCoresMask();
    tel.pcideCoresMask       = hwSmp.getPcideCoresMask();
    tel.specCtrlCoresMask    = hwSmp.getSpecCtrlCoresMask();

    // 4. Speculative Execution, Side-Channel & ISA Security Capabilities
    tel.baseCpuCaps          = hwSmp.getCpuSecurityCaps();
    tel.extCpuCaps           = hwSmp.getExtCpuSecurityCaps();
    tel.archCapabilitiesMsr  = hwSmp.getArchCapabilitiesMsr();
    tel.callerMitigationFlags = callerMitFlags;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a0 = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(a0), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    std::memcpy(tel.cpuVendor + 0, &b0, 4);
    std::memcpy(tel.cpuVendor + 4, &d0, 4);
    std::memcpy(tel.cpuVendor + 8, &c0, 4);
    tel.cpuVendor[12] = '\0';
#endif

    // 5. Per-Core Live Hardware Register Audit Snapshots
    uint32_t copyCores = (online < micant::abi::MICA_CPU_SEC_MAX_CORES)
                       ? online : micant::abi::MICA_CPU_SEC_MAX_CORES;
    for (uint32_t i = 0; i < copyCores; ++i) {
        if (const auto* snap = hwSmp.getCoreSecuritySnapshot(i)) {
            tel.cores[i] = *snap;
        }
    }
}

void HalpFillSchedulerSmpTelemetry(
    micant::abi::MicaSchedulerSmpTelemetry& tel,
    const micant::km::ps_baremetal::Cr3ProcessSlot* callerProc
) noexcept {
    tel = micant::abi::MicaSchedulerSmpTelemetry{};
    auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    auto& irql  = micant::km::irql_dpc::BareMetalIrqlDpcEngine::get();
    auto& mp    = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    auto& acpi  = micant::km::acpi_baremetal::BareMetalAcpiHal::get();

    uint32_t online = hwSmp.getOnlineCoreCount();
    if (online == 0u) online = 1u;
    uint32_t sratNodes = acpi.getSratNumaNodes();
    tel.onlineCores           = online;
    tel.numaNodeCount         = (sratNodes > 0u) ? sratNodes : 1u;
    tel.apicModeX2            = hwSmp.isX2Apic() ? 1u : 0u;
    tel.readySummaryMask      = mp.getReadySummaryMask();
    tel.activeProcessorMask   = hwSmp.getActiveProcessorMask();
    tel.balanceSetScans       = mp.getBalanceSetScans();
    tel.starvationBoosts      = mp.getStarvationBoosts();
    tel.priorityClassChanges  = mp.getPriorityClassChanges();
    tel.realtimePreemptions   = mp.getRealtimePreemptions();
    tel.idealProcessorHits    = mp.getIdealProcessorHits();
    tel.workStealMigrations   = mp.getWorkStealMigrations();
    tel.ipiGenericCallsTotal  = hwSmp.getIpiGenericCallsTotal();
    tel.ipiGenericCoreExecs   = hwSmp.getIpiGenericCoreExecs();
    tel.tlbShootdownsTotal    = hwSmp.getTotalTlbShootdowns();
    tel.tlbShootdownCoreAcks  = hwSmp.getTlbShootdownCoreAcks();
    tel.crossCoreDpcsQueued   = irql.getTotalCrossCoreDpcsQueued();
    tel.crossCoreDpcsRetired  = irql.getTotalCrossCoreDpcsRetired();
    tel.apClockDpcsTotal      = irql.getTotalApClockDpcs();
    if (callerProc) {
        tel.callerPriorityClass  = callerProc->priorityClass;
        tel.callerBasePriority   = static_cast<int32_t>(callerProc->basePriority);
        tel.callerIdealProcessor = (callerProc->idealProcessor < online)
                                 ? callerProc->idealProcessor : callerProc->lastCoreIdx;
    } else {
        tel.callerPriorityClass  = micant::abi::MICA_NORMAL_PRIORITY_CLASS;
        tel.callerBasePriority   = micant::abi::MICA_NT_PRIORITY_NORMAL;
        tel.callerIdealProcessor = 0u;
    }

    uint32_t curCore = hwSmp.getCurrentLogicalCoreIdx();
    uint32_t copyN = (online < micant::abi::MICA_SCHED_SMP_MAX_CORES)
                   ? online : micant::abi::MICA_SCHED_SMP_MAX_CORES;
    for (uint32_t i = 0; i < copyN; ++i) {
        auto& dst = tel.perCpu[i];
        dst.logicalCoreIdx = i;
        if (const auto* kp = hwSmp.getKpcr(i)) {
            dst.hardwareApicId  = kp->hardwareApicId;
            dst.online          = __atomic_load_n(&kp->onlineFlag, __ATOMIC_ACQUIRE);
            dst.currentPid      = (i == 0 && mp.getCurrentProcess())
                                ? mp.getCurrentProcess()->pid
                                : __atomic_load_n(&kp->prcb.currentPid, __ATOMIC_ACQUIRE);
            dst.idleTicks       = __atomic_load_n(&kp->prcb.idleTicks, __ATOMIC_ACQUIRE);
            dst.kernelTicks     = __atomic_load_n(&kp->prcb.kernelTicks, __ATOMIC_ACQUIRE);
            dst.userTicks       = __atomic_load_n(&kp->prcb.userTicks, __ATOMIC_ACQUIRE);
            dst.ipiGenericCount = __atomic_load_n(&kp->prcb.ipiGenericCount, __ATOMIC_ACQUIRE);
            dst.tlbFlushCount   = __atomic_load_n(&kp->prcb.tlbFlushCount, __ATOMIC_ACQUIRE);
            dst.contextSwitches = (i == 0)
                                ? (mp.getTotalPreemptiveSwitches() + mp.getTotalVoluntaryYields())
                                : __atomic_load_n(&kp->prcb.cr3Switches, __ATOMIC_ACQUIRE);
        }
        dst.currentIrql       = irql.getCurrentIrql(i);
        dst.hwCr8             = (i == curCore) ? micant::km::irql_dpc::BareMetalIrqlDpcEngine::readHardwareCr8()
                                               : dst.currentIrql;
        dst.dpcCount          = irql.getPerCpuDpcsRetired(i);
        dst.clockDpcCount     = irql.getPerCpuClockDpcs(i);
        dst.crossCoreDpcCount = irql.getPerCpuCrossCoreDpcsRetired(i);
    }
}

void HalpFillHmbMmTelemetry(micant::abi::MicaHmbMmTelemetry& tel) noexcept {
    std::memset(&tel, 0, sizeof(tel));
    const auto& hmb   = micant::km::hmb_pagefile::HmbPagefileManager::get();
    const auto& ht    = hmb.getTelemetry();
    const auto& zswap = micant::km::hmb_pagefile::HmbZSwapEngine::get();
    const auto& pfn   = micant::km::mm_baremetal::BareMetalPfnAllocator::get();
    const auto& mmt   = micant::km::mm_baremetal::BareMetalMemoryManager::get().getTelemetry();
    const auto& kpool = micant::km::mm_baremetal::BareMetalHmbKernelPool::get();

    tel.hmbMagic              = micant::km::hmb_pagefile::HMB_MAGIC_UINT64;
    tel.hmbVersion            = micant::km::hmb_pagefile::HMB_VERSION_2_0;
    tel.hmbMounted            = hmb.isDiskMounted() ? 1u : 0u;
    tel.hmbBaseLba            = hmb.getBaseLba();
    tel.hmbTotalSlots         = hmb.getTotalSlots();
    tel.hmbActiveSlots        = hmb.getAllocatedSlots();
    tel.hmbFreeSlots          = hmb.getFreeSlots();
    tel.hmbPageOuts           = ht.pageOutsCount;
    tel.hmbPageIns            = ht.pageInsCount;
    tel.hmbZeroDedupHits      = ht.zeroPageDedupHits;
    tel.hmbPatternDedupHits   = ht.patternDedupHits;
    tel.hmbZSwapHits          = ht.zSwapHits;
    tel.hmbZSwapActiveSlots   = zswap.getActiveZSlots();
    tel.hmbDiskSwapOuts       = ht.diskSwapOuts;
    tel.hmbDiskSwapIns        = ht.diskSwapIns;
    tel.hmbSectorsWritten     = ht.totalSectorsWritten;
    tel.hmbSectorsRead        = ht.totalSectorsRead;
    tel.hmbBytesSaved         = ht.bytesSavedByCompression;
    tel.hmbClusterBursts      = ht.dmaBurstCount;
    tel.pfnTotalPages         = pfn.getTotalPages();
    tel.pfnFreePages          = pfn.getFreePages();
    tel.pfnAllocatedPages     = pfn.getAllocatedPages();
    tel.pfnLockedPages        = pfn.getLockedPages();
    tel.pfnLargePages2Mb      = pfn.getLargePages2Mb();
    tel.mmTransitionFaults    = mmt.transitionFaults;
    tel.mmApTransitionFaults  = mmt.apTransitionFaults;
    tel.mmWorkingSetTrims     = mmt.workingSetTrims;
    tel.mmPagesTrimmed        = mmt.pagesTrimmed;
    tel.mmResetPagesDiscarded = mmt.resetPagesDiscarded;
    tel.mmFlushedSectionPages = mmt.flushedSectionPages;
    tel.kpoolTotalSlots       = kpool.getTotalSlots();
    tel.kpoolActiveSlots      = kpool.getActiveSlots();
    tel.kpoolTotalAllocs      = kpool.getTotalAllocs();
    tel.kpoolTotalFrees       = kpool.getTotalFrees();
    tel.kpoolBytesInUse       = kpool.getBytesInUse();
    const char* tr = hmb.getTransportName();
    size_t ti = 0;
    if (tr) {
        while (tr[ti] && ti + 1 < sizeof(tel.hmbTransport)) {
            tel.hmbTransport[ti] = tr[ti];
            ++ti;
        }
    }
    tel.hmbTransport[ti] = '\0';
}

void HalpFillMemoryStatusEx(micant::abi::MicaMemoryStatusEx& ms) noexcept {
    std::memset(&ms, 0, sizeof(ms));
    const auto& pfn = micant::km::mm_baremetal::BareMetalPfnAllocator::get();
    const auto& hmb = micant::km::hmb_pagefile::HmbPagefileManager::get();

    uint64_t totalPhysBytes = static_cast<uint64_t>(pfn.getTotalPages()) * 4096ULL;
    uint64_t availPhysBytes = static_cast<uint64_t>(pfn.getFreePages()) * 4096ULL;
    uint64_t totalHmbBytes  = static_cast<uint64_t>(hmb.getTotalSlots()) * 4096ULL;
    uint64_t availHmbBytes  = static_cast<uint64_t>(hmb.getFreeSlots()) * 4096ULL;

    ms.dwLength                = sizeof(micant::abi::MicaMemoryStatusEx);
    ms.ullTotalPhys            = totalPhysBytes;
    ms.ullAvailPhys            = availPhysBytes;
    ms.ullTotalPageFile        = totalPhysBytes + totalHmbBytes;
    ms.ullAvailPageFile        = availPhysBytes + availHmbBytes;
    ms.ullTotalVirtual         = 0x00007FFFFFFF0000ULL;
    ms.ullAvailVirtual         = ms.ullTotalVirtual - (static_cast<uint64_t>(pfn.getAllocatedPages()) * 4096ULL);
    ms.ullAvailExtendedVirtual = 0ULL;
    if (totalPhysBytes > 0) {
        uint64_t used = (totalPhysBytes > availPhysBytes) ? (totalPhysBytes - availPhysBytes) : 0ULL;
        ms.dwMemoryLoad = static_cast<uint32_t>((used * 100ULL) / totalPhysBytes);
    }
}

void HalpFillMtThreadTelemetry(micant::abi::MicaMtThreadTelemetry& tel) noexcept {
    auto& smp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    std::memset(&tel, 0, sizeof(tel));
    tel.magic                  = micant::abi::MICA_MT_TELEMETRY_MAGIC;
    tel.maxSmpThreadSlots      = micant::abi::MICA_MAX_SMP_THREAD_SLOTS;
    tel.totalThreadsDispatched = smp.getTotalApR3ThreadsDispatched();
    tel.totalThreadsQueued     = smp.getTotalThreadsQueued();
    tel.totalThreadsCompleted  = smp.getTotalApR3ThreadsCompleted();
    tel.activeThreadsNow       = smp.getActiveThreadCount();
    tel.perThreadTlsClones     = smp.getTotalPerThreadTlsClones();
    tel.apVmAllocs             = __atomic_load_n(&s_apVmAllocs, __ATOMIC_ACQUIRE);
    tel.apVmFrees              = __atomic_load_n(&s_apVmFrees, __ATOMIC_ACQUIRE);
    tel.apPipeWrites           = __atomic_load_n(&s_apPipeWrites, __ATOMIC_ACQUIRE);
    tel.apNestedThreadCreates  = __atomic_load_n(&s_apNestedThreadCreates, __ATOMIC_ACQUIRE);
    tel.wdkExportCount         = 200u;
}

// Milestone 71: Process Environment/CWD Inheritance, CREATE_SUSPENDED & 200-Export WDK Counters

void HalpFillProcEnv71Telemetry(micant::abi::MicaProcEnv71Telemetry& tel) noexcept {
    auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    auto& sl = micant::km::sys_loader::BareMetalSysDriverLoader::get();
    std::memset(&tel, 0, sizeof(tel));
    tel.magic                     = micant::abi::MICA_PROC_ENV71_MAGIC;
    tel.processesCreatedWithExt   = __atomic_load_n(&s_procEnv71Cnt.processesCreatedWithExt, __ATOMIC_ACQUIRE);
    tel.envBlocksPropagated       = __atomic_load_n(&s_procEnv71Cnt.envBlocksPropagated, __ATOMIC_ACQUIRE);
    tel.cwdOverridesApplied       = __atomic_load_n(&s_procEnv71Cnt.cwdOverridesApplied, __ATOMIC_ACQUIRE);
    tel.suspendedProcessesCreated = __atomic_load_n(&s_procEnv71Cnt.suspendedProcessesCreated, __ATOMIC_ACQUIRE);
    tel.primaryThreadsSuspended   = __atomic_load_n(&s_procEnv71Cnt.primaryThreadsSuspended, __ATOMIC_ACQUIRE);
    tel.primaryThreadsResumed     = __atomic_load_n(&s_procEnv71Cnt.primaryThreadsResumed, __ATOMIC_ACQUIRE);
    tel.activeSuspendedProcesses  = mp.getActiveSuspendedCount();
    tel.wdkProcEnvCalls           = sl.getWdkProcEnvCalls();
    tel.wdkExportCount            = 224u;
    tel.ntGlobalFlags             = sl.getNtGlobalFlags();
}

void HalpFillRpcEvt72Telemetry(micant::abi::MicaRpcEvt72Telemetry& tel) noexcept {
    auto& sl = micant::km::sys_loader::BareMetalSysDriverLoader::get();
    micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().fillTelemetry(
        sl.getWdkRpcEvtCalls(), 224u, tel);
}

void HalpFillSspiOle73Telemetry(micant::abi::MicaSspiOle73Telemetry& tel) noexcept {
    auto& sl = micant::km::sys_loader::BareMetalSysDriverLoader::get();
    micant::km::sspi_baremetal::BareMetalSspiEngine::get().fillTelemetry(
        sl.getWdkRegStrCalls(), 224u, tel);
}

// Milestone 69: System Telemetry, Toolhelp32, PSAPI & 186-Export WDK Counters & Helpers

uint64_t HalpComputeProcessCommittedBytes(const micant::km::ps_baremetal::Cr3ProcessSlot& sl, bool isCurrent) noexcept {
    const auto& vt = isCurrent ? micant::km::mm_baremetal::BareMetalVadTable::get() : sl.vadTable;
    uint64_t total = 0ULL;
    for (size_t i = 0; i < micant::km::mm_baremetal::BareMetalVadTable::MAX_VADS; ++i) {
        const auto* v = vt.getVad(i);
        if (!v || !v->inUse || v->endVa <= v->startVa) continue;
        if ((v->allocationType & micant::km::mm_baremetal::MEM_COMMIT) != 0u || v->allocationType == 0u) {
            total += (v->endVa - v->startVa);
        }
    }
    if (total == 0ULL) {
        total = static_cast<uint64_t>(sl.exeSizeOfImage) +
                micant::km::ps_baremetal::PROC_STACK_SIZE +
                micant::km::ps_baremetal::PROC_TEB_SIZE;
    }
    return total;
}

void HalpFillSysInfoBasic(micant::abi::MicaSystemBasicInfo& out) noexcept {
    std::memset(&out, 0, sizeof(out));
    const auto& pfn = micant::km::mm_baremetal::BareMetalPfnAllocator::get();
    const auto& smp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    uint32_t online = smp.getOnlineCoreCount() ? smp.getOnlineCoreCount() : 1u;
    out.timerResolution              = 100000u; // 10 ms / 100 Hz
    out.pageSize                     = 4096u;
    out.numberOfPhysicalPages        = static_cast<uint32_t>(pfn.getTotalPages());
    out.lowestPhysicalPageNumber     = 1u;
    out.highestPhysicalPageNumber    = static_cast<uint32_t>(pfn.getTotalPages());
    out.allocationGranularity        = 65536u;
    out.minimumUserModeAddress       = 0x0000000000010000ULL;
    out.maximumUserModeAddress       = 0x00007FFFFFFEFFFFULL;
    out.activeProcessorsAffinityMask = (online >= 64u) ? ~0ULL : ((1ULL << online) - 1ULL);
    out.numberOfProcessors           = static_cast<uint8_t>(online);
}

void HalpFillSysInfoTimeOfDay(micant::abi::MicaSystemTimeOfDayInfo& out) noexcept {
    std::memset(&out, 0, sizeof(out));
    uint64_t nowFt = HalpQueryLiveFileTime100ns();
    uint64_t up100ns = HalpQueryMonotonicMs() * 10000ULL;
    out.currentTime  = static_cast<int64_t>(nowFt);
    out.bootTime     = static_cast<int64_t>((nowFt > up100ns) ? (nowFt - up100ns) : nowFt);
    out.timeZoneBias = 0LL;
    out.timeZoneId   = 0u;
    out.bootTimeBias = 0ULL;
}

void HalpFillSysInfoHandleSnap(micant::abi::MicaSystemHandleSnapshot& out) noexcept {
    std::memset(&out, 0, sizeof(out));
    out.magic = micant::abi::MICA_SYSINFO69_MAGIC;
    micant::abi::MicaObTelemetry obt{};
    micant::km::ob_sync::BareMetalDispatcherManager::get().queryTelemetry(obt);
    micant::abi::MicaIpcTelemetry ipct{};
    micant::km::ipc_baremetal::BareMetalPipeManager::get().fillTelemetry(ipct);
    micant::km::ipc_baremetal::BareMetalAlpcManager::get().fillTelemetry(ipct);
    auto srmt = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().getTelemetry();
    auto iot  = micant::km::io_baremetal::BareMetalIoCompletionManager::get().getTelemetry();
    micant::abi::MicaJobApcTelemetry jat{};
    micant::km::job_apc_baremetal::BareMetalJobManager::get().fillTelemetry(jat);
    auto nett = micant::km::net_stack::BareMetalNdisAfdEngine::get().getTelemetry(200u);

    auto& mp  = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    auto& smp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    uint32_t procs = 0u;
    for (size_t i = 0; i < micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS; ++i) {
        const auto* sl = mp.getSlot(i);
        if (sl && sl->inUse && sl->state != micant::km::ps_baremetal::Cr3ProcState::Terminated) ++procs;
    }
    uint32_t threads = procs + smp.getActiveThreadCount();

    out.obHandles        = obt.activeHandles;
    out.pipeHandles      = ipct.activePipes;
    out.alpcHandles      = ipct.activeAlpcPorts;
    out.socketHandles    = nett.activeSockets;
    out.tokenHandles     = srmt.activeTokenHandles;
    out.iocpHandles      = iot.activeIocps;
    out.jobHandles       = jat.activeJobs;
    out.activeProcesses  = procs;
    out.activeThreads    = threads;
    out.totalOpenHandles = out.obHandles + out.pipeHandles + out.alpcHandles +
                           out.socketHandles + out.tokenHandles + out.iocpHandles + out.jobHandles +
                           procs; // include process handles
}

void HalpFillPerformanceInfo(micant::abi::MicaPerformanceInfo& out) noexcept {
    std::memset(&out, 0, sizeof(out));
    const auto& pfn = micant::km::mm_baremetal::BareMetalPfnAllocator::get();
    const auto& hmb = micant::km::hmb_pagefile::HmbPagefileManager::get();
    micant::abi::MicaSystemHandleSnapshot hs{};
    HalpFillSysInfoHandleSnap(hs);

    uint64_t totalPages = static_cast<uint64_t>(pfn.getTotalPages());
    uint64_t freePages  = static_cast<uint64_t>(pfn.getFreePages());
    uint64_t usedPages  = static_cast<uint64_t>(pfn.getAllocatedPages());
    if (usedPages == 0ULL && totalPages > freePages) usedPages = totalPages - freePages;

    out.cb                = sizeof(micant::abi::MicaPerformanceInfo);
    out.commitTotal       = usedPages;
    out.commitLimit       = totalPages + static_cast<uint64_t>(hmb.getTotalSlots());
    out.commitPeak        = usedPages;
    out.physicalTotal     = totalPages;
    out.physicalAvailable = freePages;
    out.systemCache       = 64ULL; // Active Cc VACB cache pages
    out.kernelTotal       = 256ULL;
    out.kernelPaged       = 128ULL;
    out.kernelNonpaged    = 128ULL;
    out.pageSize          = 4096ULL;
    out.handleCount       = hs.totalOpenHandles;
    out.processCount      = hs.activeProcesses;
    out.threadCount       = hs.activeThreads;
}

uint32_t HalpCollectProcessList(micant::abi::MicaProcSnapEntry* dst, uint32_t maxSlots) noexcept {
    auto& mp  = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    auto& smp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    const auto* cur = mp.getCurrentProcess();
    uint32_t outCnt = 0u;
    for (size_t i = 0; i < micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS && outCnt < maxSlots; ++i) {
        const auto* sl = mp.getSlot(i);
        if (!sl || !sl->inUse || sl->state == micant::km::ps_baremetal::Cr3ProcState::Terminated) continue;
        micant::abi::MicaProcSnapEntry e{};
        e.pid          = sl->pid;
        e.parentPid    = sl->parentPid;
        e.basePriority = sl->basePriority;
        e.sessionId    = sl->sessionId;
        e.moduleCount  = static_cast<uint32_t>(sl->peLoader.getLoadedModuleCount()) + 1u;
        uint32_t thCnt = 1u;
        for (size_t t = 1; t < micant::km::smp_baremetal::MAX_SMP_THREADS; ++t) {
            const auto* ts = smp.getThreadSlot(t);
            if (!ts || ts->ownerPid != sl->pid) continue;
            uint32_t st = __atomic_load_n(&ts->state, __ATOMIC_ACQUIRE);
            if (st == static_cast<uint32_t>(micant::km::smp_baremetal::SmpThreadState::Dispatched) ||
                st == static_cast<uint32_t>(micant::km::smp_baremetal::SmpThreadState::Running) ||
                st == static_cast<uint32_t>(micant::km::smp_baremetal::SmpThreadState::Suspended) ||
                st == static_cast<uint32_t>(micant::km::smp_baremetal::SmpThreadState::ReadyQueued)) {
                ++thCnt;
            }
        }
        e.threadCount     = thCnt;
        e.workingSetBytes = HalpComputeProcessCommittedBytes(*sl, cur && cur->pid == sl->pid);
        size_t k = 0u;
        while (sl->imageName[k] && k + 1u < sizeof(e.imageName)) { e.imageName[k] = sl->imageName[k]; ++k; }
        e.imageName[k] = '\0';
        dst[outCnt++] = e;
    }
    return outCnt;
}

uint32_t HalpCollectThreadList(micant::abi::MicaThreadSnapEntry* dst, uint32_t maxSlots) noexcept {
    auto& mp  = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    auto& smp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    uint32_t outCnt = 0u;
    for (size_t i = 0; i < micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS && outCnt < maxSlots; ++i) {
        const auto* sl = mp.getSlot(i);
        if (!sl || !sl->inUse || sl->state == micant::km::ps_baremetal::Cr3ProcState::Terminated) continue;
        micant::abi::MicaThreadSnapEntry e{};
        e.tid           = sl->tid;
        e.ownerPid      = sl->pid;
        e.basePriority  = sl->basePriority;
        e.deltaPriority = sl->dynamicPriority - sl->basePriority;
        e.coreApicId    = sl->lastCoreIdx;
        e.state         = static_cast<uint32_t>(sl->state);
        dst[outCnt++] = e;
    }
    for (size_t t = 1; t < micant::km::smp_baremetal::MAX_SMP_THREADS && outCnt < maxSlots; ++t) {
        const auto* ts = smp.getThreadSlot(t);
        if (!ts) continue;
        uint32_t st = __atomic_load_n(&ts->state, __ATOMIC_ACQUIRE);
        if (st == static_cast<uint32_t>(micant::km::smp_baremetal::SmpThreadState::Dispatched) ||
            st == static_cast<uint32_t>(micant::km::smp_baremetal::SmpThreadState::Running) ||
            st == static_cast<uint32_t>(micant::km::smp_baremetal::SmpThreadState::Suspended) ||
            st == static_cast<uint32_t>(micant::km::smp_baremetal::SmpThreadState::ReadyQueued)) {
            micant::abi::MicaThreadSnapEntry e{};
            e.tid           = ts->threadId;
            e.ownerPid      = ts->ownerPid;
            e.basePriority  = ts->basePriority;
            e.deltaPriority = ts->dynamicPriority - ts->basePriority;
            e.coreApicId    = __atomic_load_n(&ts->executedOnApicId, __ATOMIC_ACQUIRE);
            e.state         = st;
            dst[outCnt++] = e;
        }
    }
    return outCnt;
}

bool HalpFillProcessMemCounters(uint32_t targetPid, micant::abi::MicaProcessMemCounters& out) noexcept {
    auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    const auto* cur = mp.getCurrentProcess();
    const micant::km::ps_baremetal::Cr3ProcessSlot* target = nullptr;
    for (size_t i = 0; i < micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS; ++i) {
        const auto* sl = mp.getSlot(i);
        if (sl && sl->inUse && sl->pid == targetPid) { target = sl; break; }
    }
    if (!target) return false;
    uint64_t committed = HalpComputeProcessCommittedBytes(*target, cur && cur->pid == targetPid);
    std::memset(&out, 0, sizeof(out));
    out.cb                         = sizeof(micant::abi::MicaProcessMemCounters);
    out.pageFaultCount             = static_cast<uint32_t>(target->syscallCount & 0xFFFFu) + 16u;
    out.workingSetSize             = committed;
    out.peakWorkingSetSize         = committed;
    out.quotaPagedPoolUsage        = 32768ULL;
    out.quotaPeakPagedPoolUsage    = 32768ULL;
    out.quotaNonPagedPoolUsage     = 16384ULL;
    out.quotaPeakNonPagedPoolUsage = 16384ULL;
    out.pagefileUsage              = committed;
    out.peakPagefileUsage          = committed;
    out.privateUsage               = committed;
    return true;
}

uint32_t HalpCollectProcessModules(uint32_t targetPid, micant::abi::MicaProcModuleEntry* dst, uint32_t maxSlots) noexcept {
    auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    const micant::km::ps_baremetal::Cr3ProcessSlot* target = nullptr;
    for (size_t i = 0; i < micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS; ++i) {
        const auto* sl = mp.getSlot(i);
        if (sl && sl->inUse && sl->pid == targetPid) { target = sl; break; }
    }
    if (!target || maxSlots == 0u) return 0u;
    uint32_t outCnt = 0u;
    // Entry 0: Main EXE
    {
        micant::abi::MicaProcModuleEntry e{};
        e.baseVa       = target->exeBaseVa;
        e.sizeOfImage  = target->exeSizeOfImage ? target->exeSizeOfImage : 65536u;
        e.flags        = 1u;
        e.entryPointVa = target->entryPointVa;
        size_t k = 0u;
        while (target->imageName[k] && k + 1u < sizeof(e.moduleName)) { e.moduleName[k] = target->imageName[k]; ++k; }
        e.moduleName[k] = '\0';
        dst[outCnt++] = e;
    }
    // Entries 1..N: All loaded DLLs from target->peLoader
    for (size_t d = 0; d < target->peLoader.getModuleSlotCap() && outCnt < maxSlots; ++d) {
        const auto* m = target->peLoader.getModule(d);
        if (!m || !m->inUse) continue;
        micant::abi::MicaProcModuleEntry e{};
        e.baseVa       = m->baseVa;
        e.sizeOfImage  = m->sizeOfImage;
        e.flags        = 0u;
        e.entryPointVa = m->entryPointVa;
        size_t k = 0u;
        while (m->name[k] && k + 1u < sizeof(e.moduleName)) { e.moduleName[k] = m->name[k]; ++k; }
        e.moduleName[k] = '\0';
        dst[outCnt++] = e;
    }
    return outCnt;
}

void HalpFillSysInfo69Telemetry(micant::abi::MicaSysInfo69Telemetry& tel) noexcept {
    std::memset(&tel, 0, sizeof(tel));
    tel.magic                 = micant::abi::MICA_SYSINFO69_MAGIC;
    tel.sysBasicQueries       = __atomic_load_n(&s_sysInfo69Cnt.sysBasicQueries, __ATOMIC_ACQUIRE);
    tel.sysTimeOfDayQueries   = __atomic_load_n(&s_sysInfo69Cnt.sysTimeOfDayQueries, __ATOMIC_ACQUIRE);
    tel.sysHandleQueries      = __atomic_load_n(&s_sysInfo69Cnt.sysHandleQueries, __ATOMIC_ACQUIRE);
    tel.sysPerfCounterQueries = __atomic_load_n(&s_sysInfo69Cnt.sysPerfCounterQueries, __ATOMIC_ACQUIRE);
    tel.procListQueries       = __atomic_load_n(&s_sysInfo69Cnt.procListQueries, __ATOMIC_ACQUIRE);
    tel.threadListQueries     = __atomic_load_n(&s_sysInfo69Cnt.threadListQueries, __ATOMIC_ACQUIRE);
    tel.procVmQueries         = __atomic_load_n(&s_sysInfo69Cnt.procVmQueries, __ATOMIC_ACQUIRE);
    tel.procModuleQueries     = __atomic_load_n(&s_sysInfo69Cnt.procModuleQueries, __ATOMIC_ACQUIRE);
    tel.procImageNameQueries  = __atomic_load_n(&s_sysInfo69Cnt.procImageNameQueries, __ATOMIC_ACQUIRE);
    tel.wdkProcInfoCalls      = micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkProcInfoCalls();
    tel.wdkExportCount        = 224u;
}



void HalpFillKernelScale74Telemetry(micant::abi::MicaKernelScale74Telemetry& tel) noexcept {
    std::memset(&tel, 0, sizeof(tel));
    tel.magic                 = micant::abi::MICA_SCALE74_MAGIC;
    tel.kernelTuCount         = g_kernelTuCount;
    tel.singletonParityMask   = g_kernelSingletonParityMask;
    tel.vadBaseCapacity       = static_cast<uint32_t>(micant::km::mm_baremetal::BareMetalVadTable::BASE_VADS);
    tel.vadMaxCapacity        = static_cast<uint32_t>(micant::km::mm_baremetal::BareMetalVadTable::MAX_VADS);
    tel.vadExtPagesActive     = micant::km::mm_baremetal::BareMetalVadTable::getExtPagesActive();
    tel.vadExtPagesPeak       = micant::km::mm_baremetal::BareMetalVadTable::getExtPagesPeak();
    tel.vadExtPagesAllocTotal = micant::km::mm_baremetal::BareMetalVadTable::getExtPagesAllocTotal();
    tel.vadExtPagesFreedTotal = micant::km::mm_baremetal::BareMetalVadTable::getExtPagesFreedTotal();
    tel.procMaxSlots          = static_cast<uint32_t>(micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS);
    tel.fileHandleMaxSlots    = static_cast<uint32_t>(MAX_KERNEL_FILE_HANDLES);
    tel.sectionMaxSlots       = static_cast<uint32_t>(micant::km::section_baremetal::BareMetalSectionManager::MAX_SECTIONS);
    tel.sectionMaxPages       = static_cast<uint32_t>(micant::km::section_baremetal::BareMetalSectionManager::MAX_SECTION_PAGES);
    tel.sectionMaxHandles     = static_cast<uint32_t>(micant::km::section_baremetal::BareMetalSectionManager::MAX_SECTION_HANDLES);
    tel.sectionMaxViews       = static_cast<uint32_t>(micant::km::section_baremetal::BareMetalSectionManager::MAX_SECTION_VIEWS);
    tel.poolDynSlabsMax       = static_cast<uint32_t>(micant::km::mm_baremetal::BareMetalHmbKernelPool::MAX_DYN_SLABS);
    tel.poolBigMaxBytes       = static_cast<uint32_t>(micant::km::mm_baremetal::BareMetalHmbKernelPool::MAX_BIG_BYTES);
    tel.wdkScaleCalls         = micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkScaleCalls();
    tel.wdkExportCount        = 264u;
}

void HalpFillNetWts75Telemetry(micant::abi::MicaNetWts75Telemetry& tel) noexcept {
    micant::km::net_wts_baremetal::BareMetalNetWtsEngine::get().fillTelemetry(
        tel, micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkNetWtsCalls()
    );
}

void HalpFillPnpPwr76Telemetry(micant::abi::MicaPnpPwr76Telemetry& tel) noexcept {
    micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get().fillTelemetry(
        tel, micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkPnpPwrCalls()
    );
}

void HalpFillDnsTrust77Telemetry(micant::abi::MicaDnsTrust77Telemetry& tel) noexcept {
    micant::km::dns_trust77_baremetal::BareMetalDnsTrust77Engine::get().fillTelemetry(
        tel, micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkDnsTrustCalls()
    );
}

void HalpFillComRt78Telemetry(micant::abi::MicaComRt78Telemetry& tel) noexcept {
    micant::km::com_runtime78_baremetal::BareMetalComRuntime78Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkComRtCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillDwmDxgi79Telemetry(micant::abi::MicaDwmDxgi79Telemetry& tel) noexcept {
    micant::km::dwm_dxgi79_baremetal::BareMetalDwmDxgi79Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkDwmDxgiCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillD3dD2d80Telemetry(micant::abi::MicaD3dD2d80Telemetry& tel) noexcept {
    micant::km::d3d_d2d80_baremetal::BareMetalD3dD2d80Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkD3dD2dCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillD3d12DWrite81Telemetry(micant::abi::MicaD3d12DWrite81Telemetry& tel) noexcept {
    micant::km::d3d12_dwrite81_baremetal::BareMetalD3d12DWrite81Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkD3d12DwCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillKtmWnfKsp82Telemetry(micant::abi::MicaKtmWnfKsp82Telemetry& tel) noexcept {
    micant::km::ktm_wnf_ksp82_baremetal::BareMetalKtmWnfKsp82Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkKtmWnfKspCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillIoRingVmTheme83Telemetry(micant::abi::MicaIoRingVmTheme83Telemetry& tel) noexcept {
    micant::km::ioring_vm_theme83_baremetal::BareMetalIoRingVmTheme83Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkListSidCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillCfgHidAuthzPdh84Telemetry(micant::abi::MicaCfgHidAuthzPdh84Telemetry& tel) noexcept {
    micant::km::cfg_hid_authz_pdh84_baremetal::BareMetalCfgHidAuthzPdh84Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkAclSidCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillM85Telemetry(micant::abi::MicaM85Telemetry& tel) noexcept {
    micant::km::wininet_avrt_imm_msimg85_baremetal::BareMetalM85Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkSecDescCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillM86Telemetry(micant::abi::MicaM86Telemetry& tel) noexcept {
    micant::km::cab_mpr_xinput_dsound86_baremetal::BareMetalM86Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkCompSplayCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillM87Telemetry(micant::abi::MicaM87Telemetry& tel) noexcept {
    micant::km::propsys_wer_cryptnet_oleacc87_baremetal::BareMetalM87Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkAvlTimeCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillM88Telemetry(micant::abi::MicaM88Telemetry& tel) noexcept {
    micant::km::net_wlan_bth88_baremetal::BareMetalM88Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkAvlBitTimeCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillM89Telemetry(micant::abi::MicaM89Telemetry& tel) noexcept {
    micant::km::http_url_cred_scard89_baremetal::BareMetalM89Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkSwapTimeBitCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillM90Telemetry(micant::abi::MicaM90Telemetry& tel) noexcept {
    micant::km::ras_norm_cms_vhd90_baremetal::BareMetalM90Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkUtf8RadixCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillM91Telemetry(micant::abi::MicaM91Telemetry& tel) noexcept {
    micant::km::gl_d3d9_di_img91_baremetal::BareMetalM91Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkLuidRangeCalls(),
        micant::abi::MICA_APISET_CONTRACT_COUNT
    );
}

void HalpFillM92Telemetry(micant::abi::MicaM92Telemetry& tel) noexcept {
    micant::km::mf_msi_tapi_snmp92_baremetal::BareMetalM92Engine::get().fillTelemetry(
        micant::abi::MICA_APISET_CONTRACT_COUNT,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkStrMaskLuidCalls(),
        82u,
        368u,
        tel
    );
}

void HalpFillM93Telemetry(micant::abi::MicaM93Telemetry& tel) noexcept {
    micant::km::d3dc_xml_flt_wfp93_baremetal::BareMetalM93Engine::get().fillTelemetry(
        micant::abi::MICA_APISET_CONTRACT_COUNT,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkHashTableCalls(),
        86u,
        376u,
        tel
    );
}

void HalpFillM94Telemetry(micant::abi::MicaM94Telemetry& tel) noexcept {
    micant::km::xa2_ldap_odbc_wusb94_baremetal::BareMetalM94Engine::get().fillTelemetry(
        micant::abi::MICA_APISET_CONTRACT_COUNT,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkSecSdIpv6Calls(),
        90u,
        384u,
        tel
    );
}

void HalpFillM95Telemetry(micant::abi::MicaM95Telemetry& tel) noexcept {
    micant::km::acm_glu_d3d10_clfs95_baremetal::BareMetalM95Engine::get().fillTelemetry(
        micant::abi::MICA_APISET_CONTRACT_COUNT,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkAtomTableCalls(),
        94u,
        392u,
        tel
    );
}

void HalpFillM96Telemetry(micant::abi::MicaM96Telemetry& tel) noexcept {
    micant::km::usp_vfw_ntds_lz96_baremetal::BareMetalM96Engine::get().fillTelemetry(
        micant::abi::MICA_APISET_CONTRACT_COUNT,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkNetAddrExCalls(),
        98u,
        400u,
        tel
    );
}

void HalpFillM97Telemetry(micant::abi::MicaM97Telemetry& tel) noexcept {
    micant::km::rm_slc_sfc_sens97_baremetal::BareMetalM97Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkNlsCalls()
    );
}

void HalpFillM98Telemetry(micant::abi::MicaM98Telemetry& tel) noexcept {
    micant::km::ese_tdh_dxva_wic98_baremetal::BareMetalM98Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkPrefixCalls()
    );
}

void HalpFillM99Telemetry(micant::abi::MicaM99Telemetry& tel) noexcept {
    micant::km::gdip_cui_t2e_frep99_baremetal::BareMetalM99Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkPfxCalls()
    );
}

void HalpFillM100Telemetry(micant::abi::MicaM100Telemetry& tel) noexcept {
    micant::km::oledlg_rt_mgmt_sr100_baremetal::BareMetalM100Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkCpNlsCalls()
    );
}

void HalpFillM101Telemetry(micant::abi::MicaM101Telemetry& tel) noexcept {
    micant::km::tbs_wsc_dav_csc101_baremetal::BareMetalM101Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkRegAltCalls()
    );
}

void HalpFillM102Telemetry(micant::abi::MicaM102Telemetry& tel) noexcept {
    micant::km::ndev_lperf_odbcc_pt102_baremetal::BareMetalM102Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkVerOemCalls()
    );
}

void HalpFillM103Telemetry(micant::abi::MicaM103Telemetry& tel) noexcept {
    micant::km::dmo_dd_dc_dci103_baremetal::BareMetalM103Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkRunOnceSdCalls()
    );
}

void HalpFillM104Telemetry(micant::abi::MicaM104Telemetry& tel) noexcept {
    micant::km::hlink_icm_txf_gp104_baremetal::BareMetalM104Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkTimeAclSaclCalls()
    );
}

void HalpFillM105Telemetry(micant::abi::MicaM105Telemetry& tel) noexcept {
    micant::km::avicap_shf_url_ras105_baremetal::BareMetalM105Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkFragAclMathCalls()
    );
}

void HalpFillM106Telemetry(micant::abi::MicaM106Telemetry& tel) noexcept {
    micant::km::scard_mq_qos_ndf106_baremetal::BareMetalM106Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkLargeIntCalls()
    );
}

void HalpFillM107Telemetry(micant::abi::MicaM107Telemetry& tel) noexcept {
    micant::km::acl_ads_clus_tc107_baremetal::BareMetalM107Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkMemRandTimeCalls()
    );
}

void HalpFillM108Telemetry(micant::abi::MicaM108Telemetry& tel) noexcept {
    micant::km::ws_cps_wsk_mfrw108_baremetal::BareMetalM108Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdkSListAlignCalls()
    );
}

void HalpFillM109Telemetry(micant::abi::MicaM109Telemetry& tel) noexcept {
    micant::km::wds_evr_p2p_sch109_baremetal::BareMetalM109Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk504LandmarkCalls()
    );
}

void HalpFillM110Telemetry(micant::abi::MicaM110Telemetry& tel) noexcept {
    micant::km::mf_lan_sti_sam110_baremetal::BareMetalM110Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk512LandmarkCalls()
    );
}

void HalpFillM111Telemetry(micant::abi::MicaM111Telemetry& tel) noexcept {
    micant::km::p2pg_mpr_dp_dh6_111_baremetal::BareMetalM111Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk520Calls()
    );
}

void HalpFillM112Telemetry(micant::abi::MicaM112Telemetry& tel) noexcept {
    micant::km::ks_dbg_avi_rns112_baremetal::BareMetalM112Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk528Calls()
    );
}

void HalpFillM113Telemetry(micant::abi::MicaM113Telemetry& tel) noexcept {
    micant::km::rtm_pat_mapi_xi9_113_baremetal::BareMetalM113Engine::get().fillTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk536Calls()
    );
}

void HalpFillM114Telemetry(micant::abi::MicaM114Telemetry& tel) noexcept {
    micant::km::m114_baremetal::BareMetalM114Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk544Calls()
    );
}

void HalpFillM115Telemetry(micant::abi::MicaM115Telemetry& tel) noexcept {
    micant::km::m115_baremetal::BareMetalM115Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk552Calls()
    );
}

void HalpFillM116Telemetry(micant::abi::MicaM116Telemetry& tel) noexcept {
    micant::km::m116_baremetal::BareMetalM116Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk560Calls()
    );
}

void HalpFillM117Telemetry(micant::abi::MicaM117Telemetry& tel) noexcept {
    micant::km::m117_baremetal::BareMetalM117Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk568Calls()
    );
}

void HalpFillM118Telemetry(micant::abi::MicaM118Telemetry& tel) noexcept {
    micant::km::m118_baremetal::BareMetalM118Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk576Calls()
    );
}

void HalpFillM119Telemetry(micant::abi::MicaM119Telemetry& tel) noexcept {
    micant::km::m119_baremetal::BareMetalM119Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk584Calls()
    );
}

void HalpFillM120Telemetry(micant::abi::MicaM120Telemetry& tel) noexcept {
    micant::km::m120_baremetal::BareMetalM120Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk592Calls()
    );
}

void HalpFillM121Telemetry(micant::abi::MicaM121Telemetry& tel) noexcept {
    micant::km::m121_baremetal::BareMetalM121Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk600Calls()
    );
}

void HalpFillM122Telemetry(micant::abi::MicaM122Telemetry& tel) noexcept {
    micant::km::m122_baremetal::BareMetalM122Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk608Calls()
    );
}

void HalpFillM123Telemetry(micant::abi::MicaM123Telemetry& tel) noexcept {
    micant::km::m123_baremetal::BareMetalM123Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk616Calls()
    );
}

void HalpFillM124Telemetry(micant::abi::MicaM124Telemetry& tel) noexcept {
    micant::km::m124_baremetal::BareMetalM124Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk624Calls()
    );
}

void HalpFillM125Telemetry(micant::abi::MicaM125Telemetry& tel) noexcept {
    micant::km::m125_baremetal::BareMetalM125Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk632Calls()
    );
}

void HalpFillM126Telemetry(micant::abi::MicaM126Telemetry& tel) noexcept {
    micant::km::m126_baremetal::BareMetalM126Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk640Calls()
    );
}

void HalpFillM127Telemetry(micant::abi::MicaM127Telemetry& tel) noexcept {
    micant::km::m127_baremetal::BareMetalM127Engine::get().queryTelemetry(
        tel,
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk648Calls()
    );
}

void HalpFillUefi128Telemetry(micant::abi::MicaUefi128Telemetry& tel) noexcept {
    micant::km::uefi128_baremetal::BareMetalUefiHardening128::get().queryTelemetry(
        tel,
        micant::km::smp_baremetal::BareMetalSmpEngine::get().getPatWcCoresMask(),
        micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk656Calls()
    );
}

void HalpFillHal129Telemetry(micant::abi::MicaHal129Telemetry& tel, bool isAp) noexcept {
    static volatile uint32_t s_apHal129Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apHal129Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M129_HAL_MAGIC;

    const auto& vtd    = micant::km::vtd_whea129::BareMetalVtdIommu129::get();
    const auto& whea   = micant::km::vtd_whea129::BareMetalWheaMca129::get();
    const auto& pci    = micant::km::hal_pci_dma::BareMetalHalPciEngine::get();
    const auto& irq    = micant::km::hal_clock_irq::BareMetalHalInterruptController::get();
    const auto& acpi   = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
    const auto& uefi   = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get();
    const auto& smp    = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.vtdActive               = vtd.isActive() ? 1u : 0u;
    tel.vtdRtps                 = vtd.isRtps() ? 1u : 0u;
    tel.vtdTes                  = vtd.isTes() ? 1u : 0u;
    tel.vtdAwLevels             = vtd.getAwLevels();
    tel.vtdDomainCount          = vtd.isActive() ? 1u : 0u;
    tel.vtdMappedGb             = vtd.getMappedGb();
    tel.vtdContextInvalidations = vtd.getContextInvCount();
    tel.vtdIotlbInvalidations   = vtd.getIotlbInvCount();
    tel.vtdGstsBefore           = vtd.getGstsBefore();
    tel.vtdGstsAfter            = vtd.getGstsAfter();
    tel.vtdCapReg               = vtd.getCapReg();
    tel.vtdEcapReg              = vtd.getEcapReg();
    tel.vtdRootTablePhys        = vtd.getRootTablePhys();
    tel.vtdSlPml4Phys           = vtd.getSlPml4Phys();

    tel.vtdFaultTestPassed      = vtd.isFaultTestPassed() ? 1u : 0u;
    tel.vtdFaultBlockedNvme     = vtd.isFaultBlockedNvme() ? 1u : 0u;
    tel.vtdFaultGuardIntact     = vtd.isFaultGuardIntact() ? 1u : 0u;
    tel.vtdFaultFrcdValid       = vtd.isFaultFrcdValid() ? 1u : 0u;
    tel.vtdFaultReason          = vtd.getFaultReason();
    tel.vtdFaultSourceId        = vtd.getFaultSourceId();
    tel.vtdRemapReadBackOk      = vtd.isRemapReadBackOk() ? 1u : 0u;
    tel.vtdFstsBeforeClear      = vtd.getFstsBeforeClear();
    tel.vtdFstsAfterClear       = vtd.getFstsAfterClear();
    tel.vtdFaultAddr            = vtd.getFaultAddr();

    tel.msixDevicesEnumerated   = pci.getMsixCapCount();
    tel.msixAffinityTestPassed  = pci.isMsixAffinityOk() ? 1u : 0u;
    tel.msixTargetApicId        = pci.getMsixTargetApicId();
    tel.msixProgrammedVector    = pci.getMsixProgVector();
    tel.msixReadbackAddr        = pci.getMsixReadbackAddr();
    tel.msixReadbackData        = pci.getMsixReadbackData();
    tel.crossCoreIrqPassed      = irq.isCrossCoreIrqPassed() ? 1u : 0u;
    tel.crossCoreIrqTargetApic  = irq.getCrossCoreTargetApic();
    tel.crossCoreIrqObservedApic= irq.getCrossCoreObservedApic();
    tel.crossCoreIrqVector      = irq.getCrossCoreVector();
    tel.crossCoreIrqObservedIrql= irq.getCrossCoreObservedIrql();
    tel.crossCoreIrqCount       = irq.getCrossCoreCount();

    tel.acpiSsdtCount           = acpi.getSsdtCount();
    tel.acpiCrsBlocksDecoded    = acpi.getCrsBlocksDecoded();
    tel.acpiCrsIrqDescs         = acpi.getCrsIrqDescs();
    tel.acpiCrsIoDescs          = acpi.getCrsIoDescs();
    tel.acpiCrsMemDescs         = acpi.getCrsMemDescs();
    tel.acpiCrsBusDescs         = acpi.getCrsBusDescs();
    tel.acpiPm1aEvtPort         = acpi.getPm1aEvtPort();
    tel.acpiPm1aEnArmed         = acpi.isPm1aEnArmed() ? 1u : 0u;
    tel.acpiPm1aEnReadback      = acpi.getPm1aEnReadback();
    tel.acpiPm1aStsReadback     = acpi.getPm1aStsReadback();
    tel.acpiSciGsi              = acpi.getSciIrq();
    uint32_t rstMask = micant::abi::MICA_HAL_RESET_CF9_KBD;
    if (uefi.isResetSystemWired()) rstMask |= micant::abi::MICA_HAL_RESET_UEFI_RT;
    if (acpi.hasResetReg())        rstMask |= micant::abi::MICA_HAL_RESET_ACPI_REG;
    if (acpi.hasS5())              rstMask |= micant::abi::MICA_HAL_RESET_ACPI_S5;
    tel.acpiResetFallbackMask   = rstMask;

    tel.mceSupported            = whea.isMceSupported() ? 1u : 0u;
    tel.mcaSupported            = whea.isMcaSupported() ? 1u : 0u;
    tel.mceCoresMask            = smp.getMceCoresMask();
    tel.mcaBankCount            = whea.getMcaBankCount();
    tel.mcaCtlPresent           = whea.getMcaCtlPresent();
    tel.mcaBanksCleared         = whea.getMcaBanksCleared();
    tel.mcgCapMsr               = whea.getMcgCapMsr();
    tel.mcgStatusMsr            = whea.getMcgStatusMsr();
    tel.wheaErrorsReported      = whea.getWheaErrorsReported();
    tel.wheaActiveNmiCallbacks  = whea.getActiveNmiCallbacks();
    tel.wheaTotalNmiRegs        = whea.getTotalNmiRegs();

    tel.wdk664Calls             = sysLdr.getWdk664Calls();
    tel.apHal129Calls           = __atomic_load_n(&s_apHal129Calls, __ATOMIC_ACQUIRE);
}

void HalpFillCpuSec130Telemetry(
    micant::abi::MicaCpuSec130Telemetry& tel,
    uint32_t callerPid,
    uint64_t callerCr3Phys,
    bool isAp
) noexcept {
    static volatile uint32_t s_apCpuSec130Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apCpuSec130Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M130_CPUSEC_MAGIC;

    const auto& cpuSec = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
    const auto& c130   = micant::km::cpusec130::BareMetalCpuSec130Engine::get();
    const auto& smp    = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.kvaMinimalShadowActive  = cpuSec.isMinimalShadowActive() ? 1u : 0u;
    tel.kvaCodePages            = cpuSec.getKvaCodePages();
    tel.kvaDataPages            = cpuSec.getKvaDataPages();
    tel.kernelTotalImagePages   = cpuSec.getKernelTotalImagePages();
    tel.userMappedKernelPages   = cpuSec.getUserMappedKernelPages();
    tel.userUnmappedKernelPages = cpuSec.getUserUnmappedKernelPages();
    tel.staticShadowPtsUsed     = cpuSec.getStaticShadowPtsUsed();
    tel.kvaCodeVa               = cpuSec.getKvaCodeVa();
    tel.kvaDataVa               = cpuSec.getKvaDataVa();
    tel.probeTextVa             = cpuSec.getProbeTextVa();
    tel.probeMzHeaderVa         = cpuSec.getProbeMzHeaderVa();
    tel.probeRdataVa            = cpuSec.getProbeRdataVa();
    cpuSec.auditMinimalShadow130(
        callerCr3Phys,
        tel.probeTextUnmappedInUser,
        tel.probeMzUnmappedInUser,
        tel.probeRdataUnmappedInUser,
        tel.probeKvaCodeMappedInUser
    );
    tel.kptiEntriesTotal    = cpuSec.getKptiEntriesTotal();
    tel.kptiExitsTotal      = cpuSec.getKptiExitsTotal();
    tel.rsbStuffsTotal      = cpuSec.getRsbStuffsTotal();
    tel.verwTotalExecutions = cpuSec.getVerwExecTotal();

    tel.pkeCoresMask       = smp.getPkeCoresMask();
    tel.pkuPteUpdatesTotal = c130.getPkuPteUpdatesTotal();

    tel.svmSupported       = c130.isSvmSupported() ? 1u : 0u;
    tel.svmEnabled         = c130.isSvmEnabled() ? 1u : 0u;
    tel.svmNptSupported    = c130.isSvmNptSupported() ? 1u : 0u;
    tel.svmNptActive       = c130.isSvmNptActive() ? 1u : 0u;
    tel.svmRevision        = c130.getSvmRevision();
    tel.svmNasid           = c130.getSvmNasid();
    tel.svmLiveVmrunPassed = c130.isSvmLiveVmrunPassed() ? 1u : 0u;
    tel.svmVmrunCount      = c130.getSvmVmrunCount();
    tel.svmLastExitCode    = c130.getSvmLastExitCode();
    tel.svmLastGuestRax    = c130.getSvmLastGuestRax();
    tel.svmGuestRipBefore  = c130.getSvmGuestRipBefore();
    tel.svmGuestRipAfter   = c130.getSvmGuestRipAfter();
    tel.svmVmcbPhys        = c130.getSvmVmcbPhys();
    tel.svmHsavePhys       = c130.getSvmHsavePhys();
    tel.svmNptCr3Phys      = c130.getSvmNptCr3Phys();

    tel.vmxSupported         = c130.isVmxSupported() ? 1u : 0u;
    tel.eptBuilderReady      = c130.isEptBuilderReady() ? 1u : 0u;
    tel.vmxFeatureControlMsr = c130.getVmxFeatureControlMsr();
    tel.vmxBasicMsr          = c130.getVmxBasicMsr();
    tel.vmxEptVpidCapMsr     = c130.getVmxEptVpidCapMsr();
    tel.eptTablePhys         = c130.getEptTablePhys();

    tel.hvciActive            = c130.isHvciActive() ? 1u : 0u;
    tel.hvciNptWxVerified     = c130.isHvciNptWxVerified() ? 1u : 0u;
    tel.hvciRwxKernelPages    = c130.getHvciRwxKernelPages();
    tel.hvciRwxDriverPages    = c130.getHvciRwxDriverPages();
    tel.hvciProtectedSections = c130.getHvciProtectedSections();
    tel.hvlFeatureMask        = c130.getHvlFeatureMask(cpuSec.isMinimalShadowActive(), smp.getPkeCoresMask() != 0u);

    tel.pcideCoresMask         = smp.getPcideCoresMask();
    tel.invpcidSupported       = micant::cpu::hasInvpcidSupport() ? 1u : 0u;
    tel.specCtrlCoresMask      = smp.getSpecCtrlCoresMask();
    tel.mdClearSupported       = ((smp.getExtCpuSecurityCaps() & micant::abi::MICA_EXTCAP_MD_CLEAR) != 0u) ? 1u : 0u;
    tel.cetCoresMask           = smp.getCetCoresMask();
    tel.callerSpecPolicyFlags  = c130.getProcessSpecPolicy(callerPid);
    tel.specPolicyUpdatesTotal = c130.getSpecPolicyUpdatesTotal();
    tel.tlbFullFlushesTotal    = c130.getTlbFullFlushesTotal();
    tel.ibpbBarriersTotal      = cpuSec.getIbpbBarriersTotal();
    tel.wdk672Calls            = sysLdr.getWdk672Calls();
    tel.apCpuSec130Calls       = __atomic_load_n(&s_apCpuSec130Calls, __ATOMIC_ACQUIRE);
}

void HalpFillUefi131Telemetry(
    micant::abi::MicaUefi131Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apUefi131Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apUefi131Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M131_UEFI_MAGIC;

    const auto& tpm2   = micant::km::tpm2_baremetal::BareMetalTpm2Engine::get();
    const auto& hiber  = micant::km::hiber_baremetal::BareMetalHiberEngine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.handoverValid = tpm2.isHandoverLoaded() ? 1u : 0u;
    if (tpm2.isHandoverLoaded()) {
        const auto& h = tpm2.getHandover();
        tel.authenticodeDirPresent         = h.authenticodeDirPresent;
        tel.authenticodeCertSize           = h.authenticodeCertSize;
        tel.authenticodeRsaBits            = h.authenticodeRsaBits;
        tel.authenticodeHashMatched        = h.authenticodeHashMatched;
        tel.authenticodeRsaVerified        = h.authenticodeRsaVerified;
        tel.authenticodeX509Valid          = h.authenticodeX509Valid;
        tel.authenticodeDbAllowed          = h.authenticodeDbAllowed;
        tel.authenticodeDbxClean           = h.authenticodeDbxClean;
        tel.authenticodeTamperRejected     = h.authenticodeTamperRejected;
        tel.authenticodeDbxRevokeRejected  = h.authenticodeDbxRevokeRejected;
        tel.dbEntryCount                   = h.dbEntryCount;
        tel.dbxEntryCount                  = h.dbxEntryCount;
        uint64_t dp = 0ULL, cp = 0ULL;
        for (int i = 0; i < 8; ++i) {
            dp = (dp << 8) | h.authenticodePeDigest[i];
            cp = (cp << 8) | h.authenticodeCertSha256[i];
        }
        tel.authenticodeDigestPrefix   = dp;
        tel.authenticodeCertHashPrefix = cp;
        std::memcpy(tel.authenticodeSignerSubject, h.authenticodeSignerSubject, sizeof(tel.authenticodeSignerSubject));

        tel.tcg2ProtocolPresent = h.tcg2ProtocolPresent;
        tel.tcg2EventCount      = h.tcg2EventCount;
        tel.tcg2PcrMask         = h.tcg2PcrMask;

        tel.gopTotalModes           = h.gopTotalModes;
        tel.gopSelectedMode         = h.gopSelectedMode;
        tel.gopCapturedModes        = h.gopCapturedModes;
        tel.bootDevicePathNodeCount = h.bootDevicePathNodeCount;
        tel.loadedImageBase         = h.loadedImageBase;
        tel.loadedImageSize         = h.loadedImageSize;
        std::memcpy(tel.bootDevicePathText, h.bootDevicePathText, sizeof(tel.bootDevicePathText));
        for (size_t i = 0; i + 1u < sizeof(tel.bootFilePath) && h.bootFilePath[i]; ++i) {
            tel.bootFilePath[i] = h.bootFilePath[i];
        }
    }

    tel.tpm2MmioProbed       = tpm2.isMmioProbed() ? 1u : 0u;
    tel.tpm2InterfaceType    = tpm2.getInterfaceType();
    tel.tpm2RawDidVid        = tpm2.getRawDidVid();
    tel.tcg2ReplayVerified   = tpm2.isReplayVerified() ? 1u : 0u;
    tel.tcg2ReplayMatchCount = tpm2.getReplayMatchCount();
    tel.tcg2Pcr8ReplayPrefix = tpm2.getPcr8ReplayPrefix();
    tel.tbsContextsCreated   = tpm2.getTbsContextsCreated();
    tel.tbsCommandsSubmitted = tpm2.getTbsCommandsSubmitted();

    tel.hiberSupported        = 1u;
    tel.hiberWriteOk          = hiber.isWriteOk() ? 1u : 0u;
    tel.hiberResumeVerifyOk   = hiber.isResumeVerifyOk() ? 1u : 0u;
    tel.hiberCleanedUp        = hiber.isCleanedUp() ? 1u : 0u;
    tel.hiberImageBytes       = static_cast<uint32_t>(micant::km::hiber_baremetal::HIBER_IMAGE_BYTES);
    tel.hiberHeaderCrc32      = hiber.getLastCrc32();
    tel.hiberLastSig          = hiber.getLastSig();
    tel.hiberRangeCount       = hiber.getRangeCount();
    tel.hiberRoundtripsTotal  = hiber.getRoundtripsTotal();
    tel.hiberContextMatchMask = hiber.getContextMatchMask();

    tel.wdk680Calls          = sysLdr.getWdk680Calls();
    tel.apUefi131Calls       = __atomic_load_n(&s_apUefi131Calls, __ATOMIC_ACQUIRE);
    tel.authVerifyCallsTotal = sysLdr.getM131AuthVerifyCalls();
    tel.entropyBytesProvided = sysLdr.getM131EntropyBytes();
}

void HalpFillHal132Telemetry(
    micant::abi::MicaHal132Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apHal132Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apHal132Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M132_HAL_MAGIC;

    const auto& vtd    = micant::km::vtd_whea129::BareMetalVtdIommu129::get();
    const auto& amdvi  = micant::km::amdvi_iommu132::BareMetalAmdViIommu132::get();
    const auto& acpi   = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
    const auto& wdt    = micant::km::hal_watchdog132::BareMetalWatchdogAndHal132::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.vtdQiSupported      = vtd.isQiSupported() ? 1u : 0u;
    tel.vtdQiActive         = vtd.isQiActive() ? 1u : 0u;
    tel.vtdIrSupported      = vtd.isIrSupported() ? 1u : 0u;
    tel.vtdEimSupported     = vtd.isEimSupported() ? 1u : 0u;
    tel.vtdEimActive        = vtd.isEimActive() ? 1u : 0u;
    tel.vtdIrtps            = vtd.isIrtps() ? 1u : 0u;
    tel.vtdIres             = vtd.isIres() ? 1u : 0u;
    tel.vtdCfiStrict        = vtd.isCfiStrict() ? 1u : 0u;
    tel.vtdGstsFinal        = vtd.getGstsFinal();
    tel.vtdIqaPhys          = vtd.getIqaPhys();
    tel.vtdIrtaPhys         = vtd.getIrtaPhys();
    tel.vtdQiWaitSeq        = vtd.getQiWaitSeq();
    tel.vtdIecInvCount      = vtd.getIecInvCount();
    tel.vtdIrteCount        = vtd.getIrteCount();
    tel.vtdNvmeRemappable   = vtd.isNvmeRemappable() ? 1u : 0u;
    tel.vtdNvmeMsgAddr      = vtd.getNvmeMsgAddr();
    tel.vtdNvmeIrqDelta     = vtd.getNvmeIrqDelta();
    tel.vtdNicRemappable    = vtd.isNicRemappable() ? 1u : 0u;
    tel.vtdNicMsgAddr       = vtd.getNicMsgAddr();
    tel.vtdIoApicRemappable = vtd.isIoApicRemappable() ? 1u : 0u;
    tel.vtdNvmeSvtVerified  = vtd.isNvmeSvtVerified() ? 1u : 0u;

    tel.amdviIvrsFound  = acpi.hasIvrs() ? 1u : 0u;
    tel.amdviActive     = amdvi.isActive() ? 1u : 0u;
    tel.amdviCmdWaitOk  = amdvi.isCmdWaitOk() ? 1u : 0u;
    tel.amdviDeviceId   = amdvi.getDeviceId() ? amdvi.getDeviceId() : acpi.getIvrsFirstDevId();
    tel.amdviMmioPhys   = amdvi.getMmioPhys() ? amdvi.getMmioPhys() : acpi.getIvrsFirstMmioPhys();
    tel.amdviDevTabPhys = amdvi.getDevTabPhys();
    tel.amdviStatusReg  = amdvi.getStatusReg();
    tel.amdviIommuCount = acpi.getIvrsIommuCount();

    tel.acpiFacsFound       = acpi.hasFacs() ? 1u : 0u;
    tel.acpiFacsVersion     = acpi.getFacsVersion();
    tel.acpiFacsPhys        = acpi.getFacsPhys();
    tel.acpiFacsWakeVector  = acpi.getFacsWakeVector();
    tel.acpiPrtMethodFound  = acpi.isAmlPrtFound() ? 1u : 0u;
    tel.acpiPrtEntryCount   = acpi.getAmlPrtEntryCount();
    tel.acpiStaMethodCount  = acpi.getAmlStaCount();
    tel.acpiAdrNameCount    = acpi.getAmlAdrCount();
    tel.acpiOscMethodFound  = acpi.isAmlOscFound() ? 1u : 0u;
    uint32_t slpMask = 0u;
    if (acpi.hasS3()) slpMask |= (1u << 3);
    if (acpi.hasS4()) slpMask |= (1u << 4);
    if (acpi.hasS5()) slpMask |= (1u << 5);
    tel.acpiSleepStatesMask = slpMask;
    tel.acpiS3SlpTypA       = acpi.getS3SlpTypA();
    tel.acpiS4SlpTypA       = acpi.getS4SlpTypA();

    tel.wdtPresent        = wdt.isWdtPresent() ? 1u : 0u;
    tel.wdtActive         = wdt.isWdtActive() ? 1u : 0u;
    tel.wdtPciBdf         = wdt.getWdtPciBdf();
    tel.wdtReloadCount    = wdt.getWdtReloadCount();
    tel.wdtMmioPhys       = wdt.getWdtMmioPhys();
    tel.wdtConfigReadback = wdt.getWdtCfgReadback();
    tel.wdtLockReadback   = wdt.getWdtLockReadback();

    tel.wdk688Calls         = sysLdr.getWdk688Calls();
    tel.apHal132Calls       = __atomic_load_n(&s_apHal132Calls, __ATOMIC_ACQUIRE);
    tel.iommuDomainsCreated = wdt.getIommuDomainsCreated();
    tel.iommuRangesMapped   = wdt.getIommuRangesMapped();
    tel.iommuDomainFlushes  = wdt.getIommuDomainFlushes();
    tel.hwCountersAllocated = wdt.getHwCountersAllocated();
}

void HalpFillCpuSec133Telemetry(
    micant::abi::MicaCpuSec133Telemetry& tel,
    uint32_t callerPid,
    bool isAp
) noexcept {
    static volatile uint32_t s_apCpuSec133Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apCpuSec133Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M133_CPUSEC_MAGIC;

    auto& c133         = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
    const auto& smp    = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.pksSupported      = c133.isPksSupported() ? 1u : 0u;
    tel.pksCoresMask      = smp.getPksCoresMask();
    tel.pksSupervisorKey  = c133.getPksSupervisorKey();
    tel.pksProbePassed    = c133.isPksProbePassed() ? 1u : 0u;
    tel.pksWriteFaultErr  = c133.getPksWriteFaultErr();
    tel.pksReadFaultErr   = c133.getPksReadFaultErr();
    tel.pksDataIntact     = c133.isPksDataIntact() ? 1u : 0u;
    tel.pksProbeRuns      = c133.getPksProbeRuns();
    tel.pksTaggedPte      = c133.getPksTaggedPte();
    tel.pksSecretVa       = c133.getPksSecretVa();

    tel.svmLiveCoresMask    = c133.getSvmLiveCoresMask();
    tel.svmPerCoreRunsTotal = c133.getSvmPerCoreRunsTotal();
    tel.npfAll3TrapsPassed  = c133.isNpfAll3TrapsPassed() ? 1u : 0u;
    tel.npfTrapRunsTotal    = c133.getNpfTrapRunsTotal();
    tel.npfSecretExitCode   = c133.getNpfSecretExitCode();
    tel.npfSecretExitInfo1  = c133.getNpfSecretExitInfo1();
    tel.npfSecretExitInfo2  = c133.getNpfSecretExitInfo2();
    tel.npfNxExecExitCode   = c133.getNpfNxExecExitCode();
    tel.npfNxExecExitInfo1  = c133.getNpfNxExecExitInfo1();
    tel.npfNxExecExitInfo2  = c133.getNpfNxExecExitInfo2();
    tel.npfRoWriteExitCode  = c133.getNpfRoWriteExitCode();
    tel.npfRoWriteExitInfo1 = c133.getNpfRoWriteExitInfo1();
    tel.npfRoWriteExitInfo2 = c133.getNpfRoWriteExitInfo2();
    tel.npfRoMirrorIntact   = c133.isNpfRoMirrorIntact() ? 1u : 0u;
    tel.svmVgifSupported    = c133.isSvmVgifSupported() ? 1u : 0u;

    tel.vmxEngineReady       = c133.isVmxEngineReady() ? 1u : 0u;
    tel.vmxHardwareActive    = c133.isVmxHardwareActive() ? 1u : 0u;
    tel.vmxOnRegionPhys      = c133.getVmxOnRegionPhys();
    tel.vmxVmcsRegionPhys    = c133.getVmxVmcsRegionPhys();
    tel.pcidManagerActive    = 1u;
    tel.pcidHwEnabled        = c133.isPcidHwEnabled() ? 1u : 0u;
    tel.pcidAllocatedCount   = c133.getAllocatedPcidCount();
    tel.callerPcid           = c133.allocateProcessPcid(callerPid ? callerPid : 4u);
    tel.cetEngineReady       = c133.isCetEngineReady() ? 1u : 0u;
    tel.cetHardwareActive    = c133.isCetHardwareActive() ? 1u : 0u;
    tel.cetPl0SspBase        = c133.getCetPl0SspBase();
    tel.la57Supported        = c133.isLa57Supported() ? 1u : 0u;
    tel.cfgGuardActive       = 1u;
    tel.cfgRegisteredTargets = c133.getCfgRegisteredTargets();
    tel.cfgValidCallsTotal   = c133.getCfgValidCallsTotal();
    tel.cfgBlockedCallsTotal = c133.getCfgBlockedCallsTotal();

    tel.wdk696Calls      = sysLdr.getWdk696Calls();
    tel.apCpuSec133Calls = __atomic_load_n(&s_apCpuSec133Calls, __ATOMIC_ACQUIRE);
}

void HalpFillSched134Telemetry(
    micant::abi::MicaSched134Telemetry& tel,
    uint32_t callerPid,
    bool isAp
) noexcept {
    static volatile uint32_t s_apSched134Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apSched134Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M134_SCHED_MAGIC;

    auto& sc           = micant::km::sched134::BareMetalSchedSmp134Engine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.cpuSetCount    = sc.getCpuSetCount();
    tel.numaNodeCount  = sc.getNumaNodeCount();
    tel.numaNode0Mask  = sc.getNumaNodeMask(0u);
    tel.numaNode1Mask  = sc.getNumaNodeMask(1u);
    sc.queryPidCpuSets(callerPid, tel.callerProcCpuSetMask, tel.callerThreadCpuSetMask,
                       tel.effectiveAffinityMask, tel.idealProcessor);
    tel.idealProcessorUpdates = sc.getIdealProcessorUpdates();
    tel.cpuSetUpdates         = sc.getCpuSetUpdates();

    tel.balanceSetBoostsTotal  = sc.getBalanceSetBoostsTotal();
    tel.lastStarvedBasePrio    = sc.getLastStarvedBasePrio();
    tel.lastStarvedBoostedPrio = sc.getLastStarvedBoostedPrio();
    tel.lastStarvedDecayedPrio = sc.getLastStarvedDecayedPrio();
    tel.balanceSetProofPassed  = sc.isBalanceSetProofPassed() ? 1u : 0u;
    tel.deferredReadyProcessed = sc.getDeferredReadyProcessed();
    tel.workStealsTotal        = sc.getWorkStealsTotal();
    tel.crossNumaStealsTotal   = sc.getCrossNumaStealsTotal();

    tel.mcsContentionPassed  = sc.isMcsContentionPassed() ? 1u : 0u;
    tel.mcsCoresMask         = sc.getMcsCoresMask();
    tel.mcsTotalAcquisitions = sc.getMcsTotalAcquisitions();
    tel.mcsContendedHandoffs = sc.getMcsContendedHandoffs();
    tel.mcsExpectedCount     = sc.getMcsExpectedCount();
    tel.mcsObservedCount     = sc.getMcsObservedCount();
    tel.mcsSharedCounter64   = sc.getMcsSharedCounter64();

    tel.coalesceTimersRegistered = sc.getCoalesceTimersRegistered();
    tel.coalescedGroupsCount     = sc.getCoalescedGroupsCount();
    tel.coalesceWakeupsSaved     = sc.getCoalesceWakeupsSaved();
    tel.coalesceLastTolerableMs  = sc.getCoalesceLastTolerableMs();
    tel.coalesceProofPassed      = sc.isCoalesceProofPassed() ? 1u : 0u;
    tel.priorityChangesTotal     = sc.getPriorityChangesTotal();

    tel.cycleCoresMask    = sc.getCycleCoresMask();
    tel.cycleSamplesTotal = sc.getCycleSamplesTotal();
    uint64_t sumCyc = 0ULL;
    for (uint32_t c = 0u; c < 4u; ++c) {
        tel.coreCycleTsc[c] = sc.getCoreCycleTsc(c);
        sumCyc += tel.coreCycleTsc[c];
    }
    tel.callerProcCycles = sc.queryProcessCycleTime(callerPid);
    tel.idleTotalCycles  = sumCyc;

    tel.wdk704Calls     = sysLdr.getWdk704Calls();
    tel.apSched134Calls = __atomic_load_n(&s_apSched134Calls, __ATOMIC_ACQUIRE);
}

void HalpFillMm135Telemetry(
    micant::abi::MicaMm135Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apMm135Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apMm135Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M135_MM_MAGIC;

    const auto& mm135  = micant::km::mm135::BareMetalMmHmb135Engine::get();
    const auto& pfn    = micant::km::mm_baremetal::BareMetalPfnAllocator::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.smkmActive          = 1u;
    tel.smkmStoresTotal     = mm135.getSmkmStoresTotal();
    tel.smkmDecompressTotal = mm135.getSmkmDecompressTotal();
    tel.smkmLastRawBytes    = mm135.getSmkmLastRawBytes();
    tel.smkmLastCompBytes   = mm135.getSmkmLastCompBytes();
    tel.smkmActiveSlots     = mm135.getSmkmActiveSlots();
    tel.smkmRatioX100       = mm135.getSmkmRatioX100();
    tel.smkmProofPassed     = mm135.isSmkmProofPassed() ? 1u : 0u;

    tel.partitionsActive           = mm135.getPartitionsActive();
    tel.partitionsCreatedTotal     = mm135.getPartitionsCreatedTotal();
    tel.quotaRejectionsTotal       = mm135.getQuotaRejectionsTotal();
    tel.partitionProofPassed       = mm135.isPartitionProofPassed() ? 1u : 0u;
    tel.systemPartitionMaxPages    = mm135.getSysPartMaxPages();
    tel.systemPartitionCommitPages = static_cast<uint32_t>(pfn.getAllocatedPages());

    tel.writeWatchResetsTotal   = mm135.getWriteWatchResetsTotal();
    tel.writeWatchQueriesTotal  = mm135.getWriteWatchQueriesTotal();
    tel.writeWatchDirtyDetected = mm135.getWriteWatchDirtyDetected();
    tel.writeWatchLastMask      = mm135.getWriteWatchLastMask();
    tel.writeWatchHwPteDirtyOk  = mm135.isWriteWatchHwPteDirtyOk() ? 1u : 0u;

    tel.aweSetsActive         = mm135.getAweSetsActive();
    tel.awePfnsAllocatedTotal = mm135.getAwePfnsAllocatedTotal();
    tel.awePfnsFreedTotal     = mm135.getAwePfnsFreedTotal();
    tel.awePfnsActive         = mm135.getAwePfnsActive();
    tel.aweMapSwitchesTotal   = mm135.getAweMapSwitchesTotal();
    tel.aweNumaNode1Allocs    = mm135.getAweNumaNode1Allocs();

    tel.poolTagsTracked       = mm135.getPoolTagsTracked();
    tel.poolTaggedAllocsTotal = mm135.getPoolTaggedAllocsTotal();
    tel.poolTaggedFreesTotal  = mm135.getPoolTaggedFreesTotal();
    tel.secureVmActive        = mm135.getSecureVmActive();
    tel.secureVmOpsTotal      = mm135.getSecureVmOpsTotal();
    tel.pagableLocksActive    = mm135.getPagableLocksActive();
    tel.pagableLocksTotal     = mm135.getPagableLocksTotal();
    tel.mmCopyMemOpsTotal     = mm135.getMmCopyMemOpsTotal();
    tel.mmPrefetchPagesTotal  = mm135.getMmPrefetchPagesTotal();
    tel.workingSetPagesLive   = static_cast<uint32_t>(pfn.getAllocatedPages());
    tel.freePfnPagesLive      = pfn.getFreePages();

    tel.wdk712Calls  = sysLdr.getWdk712Calls();
    tel.apMm135Calls = __atomic_load_n(&s_apMm135Calls, __ATOMIC_ACQUIRE);
}

void HalpFillObSrm136Telemetry(
    micant::abi::MicaObSrm136Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apObSrm136Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apObSrm136Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M136_OBSRM_MAGIC;

    const auto& ob136  = micant::km::obsrm136::BareMetalObSrm136Engine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.privateNsActive          = ob136.getPrivateNsActive();
    tel.privateNsCreatedTotal    = ob136.getPrivateNsCreatedTotal();
    tel.boundaryDescCreatedTotal = ob136.getBoundaryDescCreatedTotal();
    tel.privateNsAllowChecks     = ob136.getPrivateNsAllowChecks();
    tel.privateNsDenyChecks      = ob136.getPrivateNsDenyChecks();
    tel.privateNsProofPassed     = ob136.isPrivateNsProofPassed() ? 1u : 0u;

    tel.pushLockCoresMask      = ob136.getPushLockCoresMask();
    tel.pushLockExclAcqTotal   = ob136.getPushLockExclAcqTotal();
    tel.pushLockSharedAcqTotal = ob136.getPushLockSharedAcqTotal();
    tel.pushLockExpectedCount  = ob136.getPushLockExpectedCount();
    tel.pushLockObservedCount  = ob136.getPushLockObservedCount();
    tel.rundownExOpsTotal      = ob136.getRundownExOpsTotal();
    tel.rundownBlocksAfterStop = ob136.getRundownBlocksAfterStop();
    tel.guardedMutexAcqTotal   = ob136.getGuardedMutexAcqTotal();
    tel.sync4CoreProofPassed   = ob136.isSync4CoreProofPassed() ? 1u : 0u;
    tel.obByNameLookupsTotal   = ob136.getObByNameLookupsTotal();

    tel.lowBoxTokensActive       = ob136.getLowBoxTokensActive();
    tel.lowBoxTokensCreated      = ob136.getLowBoxTokensCreated();
    tel.capSidAllowCount         = ob136.getCapSidAllowCount();
    tel.capSidDenyCount          = ob136.getCapSidDenyCount();
    tel.appContainerProofPassed  = ob136.isAppContainerProofPassed() ? 1u : 0u;
    tel.impersonationsActive     = ob136.getImpersonationsActive();
    tel.impersonationsTotal      = ob136.getImpersonationsTotal();
    tel.saclAuditEventsTotal     = ob136.getSaclAuditEventsTotal();
    tel.impersonationProofPassed = ob136.isImpersonationProofPassed() ? 1u : 0u;

    tel.alpcSectionViewsActive  = ob136.getAlpcSectionViewsActive();
    tel.alpcSectionViewsTotal   = ob136.getAlpcSectionViewsTotal();
    tel.alpcZeroCopyBytesTotal  = ob136.getAlpcZeroCopyBytesTotal();
    tel.alpcImpersonationsTotal = ob136.getAlpcImpersonationsTotal();
    tel.alpcSectionProofPassed  = ob136.isAlpcSectionProofPassed() ? 1u : 0u;
    tel.alpcLastZeroCopyFnv64   = ob136.getAlpcLastZeroCopyFnv64();

    tel.wdk720Calls     = sysLdr.getWdk720Calls();
    tel.apObSrm136Calls = __atomic_load_n(&s_apObSrm136Calls, __ATOMIC_ACQUIRE);
}

void HalpFillIoFs137Telemetry(
    micant::abi::MicaIoFs137Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apIoFs137Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apIoFs137Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M137_IOFS_MAGIC;

    const auto& io137  = micant::km::iofs137::BareMetalIoFs137Engine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.bypassIoLayersReady    = io137.getBypassLayersReady();
    tel.bypassIoEnableCount    = io137.getBypassEnableCount();
    tel.bypassIoFastReadsTotal = io137.getBypassFastReadsTotal();
    tel.bypassIoVetoCount      = io137.getBypassVetoCount();
    tel.bypassIoActiveStreams  = io137.getBypassActiveStreams();
    tel.bypassIoProofPassed    = io137.isBypassProofPassed() ? 1u : 0u;
    tel.fsNotifyReportsTotal   = io137.getFsNotifyReportsTotal();

    tel.csqQueuesInitialized  = io137.getCsqQueuesInit();
    tel.csqIrpsInsertedTotal  = io137.getCsqIrpsInserted();
    tel.csqIrpsDequeuedTotal  = io137.getCsqIrpsDequeued();
    tel.csqIrpsCancelledTotal = io137.getCsqIrpsCancelled();
    tel.csqIrpsPendingNow     = io137.getCsqIrpsPendingNow();
    tel.irp3LayerUnwindTrace  = io137.getIrp3LayerUnwindTrace();
    tel.csqUnwindProofPassed  = io137.isCsqUnwindProofPassed() ? 1u : 0u;

    tel.ntfsAdsActiveStreams      = io137.getAdsActiveStreams();
    tel.ntfsAdsRoundtripsTotal    = io137.getAdsRoundtripsTotal();
    tel.ntfsReparseActiveCount    = io137.getReparseActiveCount();
    tel.ntfsReparseResolvesTotal  = io137.getReparseResolvesTotal();
    tel.ntfsLastReparseTag        = io137.getLastReparseTag();
    tel.ntfsAdsReparseProofPassed = io137.isAdsReparseProofPassed() ? 1u : 0u;

    tel.sparseLogicalBytes     = io137.getSparseLogicalBytes();
    tel.sparseAllocatedBytes   = io137.getSparseAllocatedBytes();
    tel.sparseRangeCount       = io137.getSparseRangeCount();
    tel.usnRecordsEmittedTotal = io137.getUsnRecordsEmitted();
    tel.usnJournalId           = io137.getUsnJournalId();
    tel.usnNextOffset          = io137.getUsnNextOffset();
    tel.sparseUsnProofPassed   = io137.isSparseUsnProofPassed() ? 1u : 0u;
    tel.fileExclLocksActive    = io137.getFileExclLocksActive();

    tel.byteLocksActive         = io137.getByteLocksActive();
    tel.byteLocksGrantedTotal   = io137.getByteLocksGranted();
    tel.byteLocksDeniedTotal    = io137.getByteLocksDenied();
    tel.byteLockReadChecksTotal = io137.getByteLockReadChecks();
    tel.byteLockProofPassed     = io137.isByteLockProofPassed() ? 1u : 0u;

    tel.wdk728Calls    = sysLdr.getWdk728Calls();
    tel.apIoFs137Calls = __atomic_load_n(&s_apIoFs137Calls, __ATOMIC_ACQUIRE);
}

void HalpFillMmHotPath138Telemetry(
    micant::abi::MicaMmHotPath138Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apMm138Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apMm138Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M138_MMHP_MAGIC;

    const auto& hmbTel = micant::km::hmb_pagefile::HmbPagefileManager::get().getTelemetry();
    const auto& mm138  = micant::km::mm138::BareMetalMmHotPath138Engine::get();
    const auto& kpool  = micant::km::mm_baremetal::BareMetalHmbKernelPool::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.hmbLz77SwapOuts     = hmbTel.lz77SwapOuts;
    tel.hmbLz77FaultIns     = hmbTel.lz77Hits;
    tel.hmbZSwapActiveSlots = static_cast<uint32_t>(micant::km::hmb_pagefile::HmbZSwapEngine::get().getActiveZSlots());
    tel.hmbLastLz77Bytes    = hmbTel.lastLz77CompBytes;

    tel.wwQueriesTotal       = mm138.getWwQueriesTotal();
    tel.wwResetsTotal        = mm138.getWwResetsTotal();
    tel.wwDirtyPagesReported = mm138.getWwDirtyPagesReported();
    tel.wwLastDirtyCount     = mm138.getWwLastDirtyCount();

    tel.awePagesActive         = mm138.getAwePagesActive();
    tel.awePagesAllocatedTotal = mm138.getAwePagesAllocated();
    tel.awePagesFreedTotal     = mm138.getAwePagesFreed();
    tel.aweMapsTotal           = mm138.getAweMapsTotal();
    tel.aweUnmapsTotal         = mm138.getAweUnmapsTotal();

    tel.livePartitionsActive  = mm138.getPartitionsActive();
    tel.livePartitionsCreated = mm138.getPartitionsCreated();
    tel.liveQuotaRejections   = mm138.getQuotaRejections();
    tel.liveNumaNode1Allocs   = mm138.getNumaNode1Allocs();
    tel.liveCommittedPagesNow = mm138.getTotalCommittedPagesNow();

    tel.livePoolTagTrackedCount = kpool.getLivePoolTagCount();
    uint32_t m138A = 0u, m138F = 0u;
    uint64_t m138B = 0ULL;
    (void)kpool.queryLivePoolTag(0x3833314Du /*'M138'*/, m138A, m138F, m138B);
    tel.livePoolTagM138Allocs      = m138A;
    tel.livePoolTagM138Frees       = m138F;
    tel.livePoolTagM138ActiveBytes = m138B;

    tel.wdk736Calls  = sysLdr.getWdk736Calls();
    tel.apMm138Calls = __atomic_load_n(&s_apMm138Calls, __ATOMIC_ACQUIRE);
}

void HalpFillIoHotPath139Telemetry(
    micant::abi::MicaIoHotPath139Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apIo139Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apIo139Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic = micant::abi::MICA_M139_IOHP_MAGIC;

    const auto& ntfs   = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
    const auto& io139  = micant::km::io139::BareMetalIoHotPath139Engine::get();
    auto&       cc     = micant::km::cc_baremetal::BareMetalCacheManager::get();
    auto&       iocp   = micant::km::io_baremetal::BareMetalIoCompletionManager::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.ntfsDiskAdsWrites          = ntfs.getAdsWrites();
    tel.ntfsDiskAdsReads           = ntfs.getAdsReads();
    tel.ntfsDiskReparseCreated     = io139.getReparseCreated();
    tel.ntfsDiskReparseResolved    = io139.getReparseResolved();
    tel.ntfsDiskSparseCreated      = io139.getSparseCreated();
    tel.ntfsDiskSparseLogicalBytes = io139.getLastSparseLogicalBytes();
    tel.ntfsDiskSparseAllocBytes   = io139.getLastSparseAllocBytes();
    tel.ntfsDiskUsnRecords         = io139.getUsnRecordCount();
    tel.ntfsDiskUsnBytes           = io139.getUsnJournalBytes();

    micant::abi::MicaCcTelemetry ccTel{};
    cc.fillTelemetry(ccTel);
    tel.ccCoherentSectionAttaches = ccTel.coherentSectionAttaches;
    tel.ccCoherentSectionDetaches = ccTel.coherentSectionDetaches;
    tel.ccReadHits                = ccTel.ccReadHits;
    tel.ccWriteHits               = ccTel.ccWriteHits;

    iocp.getCsqLiveStats(
        tel.iocpCsqEnqueued, tel.iocpCsqDequeued,
        tel.iocpCsqCancelled, tel.iocpCsqPendingNow
    );

    tel.wdk744Calls  = sysLdr.getWdk744Calls();
    tel.apIo139Calls = __atomic_load_n(&s_apIo139Calls, __ATOMIC_ACQUIRE);
}

void HalpFillObHotPath140Telemetry(
    uint32_t callerPid,
    micant::abi::MicaObHotPath140Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apOb140Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apOb140Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic          = micant::abi::MICA_M140_OBHP_MAGIC;
    tel.version        = micant::abi::MICA_M140_OBHP_VERSION;
    tel.wdkExportCount = 752u;

    const auto& bootOb = micant::km::ob_baremetal::BareMetalObjectManager::get();
    micant::km::ob_baremetal::ObjectHeader tmpHdr{};
    bool hasRpc   = bootOb.lookupSnapshot("\\RPC Control", tmpHdr, nullptr, 0);
    bool hasKd    = bootOb.lookupSnapshot("\\KnownDlls", tmpHdr, nullptr, 0);
    bool hasQq    = bootOb.lookupSnapshot("\\??", tmpHdr, nullptr, 0);
    tel.unifiedNamespaceReady = (hasRpc && hasKd && hasQq) ? 1u : 0u;

    uint32_t kdCount = 0u;
    size_t bootCnt = bootOb.getObjectCount();
    for (size_t i = 0; i < bootCnt; ++i) {
        micant::km::ob_baremetal::ObjectHeader h{};
        if (bootOb.getObjectSnapshot(i, h, nullptr, 0) &&
            h.type == micant::km::ob_baremetal::ObjectType::Section &&
            micant::km::ob_baremetal::strStartsWith(h.path, "\\KnownDlls\\")) {
            kdCount++;
        }
    }
    tel.knownDllEntries = kdCount;

    auto& alpc = micant::km::ipc_baremetal::BareMetalAlpcManager::get();
    tel.activeRpcControlPorts = alpc.getActiveConnectionPortCount();
    alpc.getAlpcSectionStats(
        tel.alpcSectionsCreated,
        tel.alpcSectionViewsMapped,
        tel.alpcSectionCrossCr3Maps,
        tel.alpcSectionViewsActive,
        tel.alpcSectionsActive
    );

    auto& srm = micant::km::srm_baremetal::BareMetalSecurityMonitor::get();
    srm.queryProcessLowBoxInfo(
        callerPid,
        tel.callerIsLowBox,
        tel.callerPackageSidHash,
        tel.callerCapabilityMask,
        tel.callerIntegrityRid
    );
    srm.getLowBoxStats(
        tel.lowBoxTokensCreated,
        tel.lowBoxFileDenials,
        tel.lowBoxObDenials
    );

    micant::km::ob_sync::BareMetalDispatcherManager::get().getAddressWakeStats(
        tel.addrWaitWakeSingles,
        tel.addrWaitWakeAlls
    );

    tel.apQueryCalls = __atomic_load_n(&s_apOb140Calls, __ATOMIC_ACQUIRE);
    tel.wdk752Calls  = micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk752Calls();
}

void HalpFillSchedHotPath141Telemetry(
    uint32_t callerPid,
    uint32_t callerTid,
    micant::abi::MicaSchedHotPath141Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apSched141Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apSched141Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic          = micant::abi::MICA_M141_SCHEDHP_MAGIC;
    tel.version        = micant::abi::MICA_M141_SCHEDHP_VERSION;
    tel.wdkExportCount = 760u;

    const auto& smp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    const auto& mp  = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();

    tel.onlineCores   = smp.getOnlineCoreCount();
    tel.callerCoreIdx = smp.getCurrentLogicalCoreIdx();

    int8_t baseP = 8, dynP = 8;
    bool pipAct = false;
    uint64_t csMask = 0ULL;
    (void)mp.queryProcessPriorityAndPip(callerPid, baseP, dynP, pipAct, csMask);
    if (callerTid != 0u && callerTid != callerPid) {
        int8_t tBase = 8, tDyn = 8;
        bool tPip = false;
        if (smp.queryThreadPriorityByTid(callerTid, tBase, tDyn, tPip)) {
            baseP  = tBase;
            dynP   = tDyn;
            pipAct = tPip;
        }
    }
    tel.callerBasePriority    = baseP;
    tel.callerDynamicPriority = dynP;
    tel.callerPipActive       = pipAct ? 1u : 0u;
    tel.callerCpuSetMask      = csMask;

    mp.getMcsSchedStats(tel.mcsSchedAcquisitions, tel.mcsSchedContended);
    mp.getPipStats(tel.pipDonationsTotal, tel.pipRestoresTotal);
    tel.balanceSetScans       = mp.getBalanceSetScans();
    tel.starvationBoosts      = mp.getStarvationBoosts();
    tel.workStealMigrations   = mp.getWorkStealMigrations();
    tel.numaLocalDispatches   = mp.getNumaLocalDispatches();
    tel.cpuSetDispatches      = mp.getCpuSetDispatches();
    tel.lapicPreemptionsTotal = mp.getLapicPreemptionsTotal();
    tel.apQueryCalls          = __atomic_load_n(&s_apSched141Calls, __ATOMIC_ACQUIRE);
    tel.wdk760Calls           = micant::km::sys_loader::BareMetalSysDriverLoader::get().getWdk760Calls();
}

void HalpFillCpuSecHotPath142Telemetry(
    micant::abi::MicaCpuSecHotPath142Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apCpuSec142Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apCpuSec142Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic          = micant::abi::MICA_M142_CPUSECHP_MAGIC;
    tel.version        = micant::abi::MICA_M142_CPUSECHP_VERSION;
    tel.wdkExportCount = 768u;

    const auto& c133   = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
    const auto& csec   = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.vtl1EnclaveReady         = c133.isVtl1EnclaveReady() ? 1u : 0u;
    tel.pksCfgTableSealed        = c133.isPksCfgSealed() ? 1u : 0u;
    tel.pksTamperFaultErr        = c133.getPksCfgTamperErr();
    tel.liveDriverCfgTargetCount = c133.getLiveDriverCfgTargetCount();
    tel.specCtrlMsrPresent       = (csec.getIbpbBarriersTotal() > 0ULL) ? 1u : 0u;
    tel.vtl1ServiceCallsTotal    = c133.getVtl1ServiceCallsTotal();
    tel.vtl1KeyNpfTrapsTotal     = c133.getVtl1KeyNpfTrapsTotal();
    tel.liveDriverCfgChecks      = c133.getLiveDriverCfgChecks();
    tel.liveDriverCfgBlocked     = c133.getLiveDriverCfgBlocked();
    tel.pksUnsealWriteResealOps  = c133.getPksUnsealWriteResealOps();
    tel.crossPidContextSwitches  = csec.getCrossPidSwitchesTotal();
    tel.ibpbBarriersTotal        = csec.getIbpbBarriersTotal();
    tel.kptiEntriesTotal         = micant::km::cpu_sec_baremetal::g_kvaTrampolineState.entriesTotal;
    tel.pksCurrentPkrs           = c133.querySupervisorProtectionKeys();
    tel.apQueryCalls             = __atomic_load_n(&s_apCpuSec142Calls, __ATOMIC_ACQUIRE);
    tel.wdk768Calls              = sysLdr.getWdk768Calls();
}

void HalpFillHalHotPath143Telemetry(
    micant::abi::MicaHalHotPath143Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apHal143Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apHal143Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic          = micant::abi::MICA_M143_HALHP_MAGIC;
    tel.version        = micant::abi::MICA_M143_HALHP_VERSION;
    tel.wdkExportCount = 776u;

    const auto& vtd    = micant::km::vtd_whea129::BareMetalVtdIommu129::get();
    const auto& amlVm  = micant::km::aml_vm143::BareMetalAcpiAmlVm143::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.vtdPerBdfDomainsActive  = vtd.isPerBdfDomainsActive() ? 1u : 0u;
    tel.nvmeDomainId            = vtd.getNvmeDomainId();
    tel.nicDomainId             = vtd.getNicDomainId();
    tel.nvmePciBdf              = vtd.getNvmePciBdf();
    tel.nicPciBdf               = vtd.getNicPciBdf();
    tel.nvmeNonIdentityDmaOk    = vtd.isNvmeNonIdentityDmaOk() ? 1u : 0u;
    tel.crossDeviceFaultTrapped = vtd.isCrossDevFaultTrapped() ? 1u : 0u;
    tel.crossDeviceFaultReason  = vtd.getCrossDevFaultReason();
    tel.crossDeviceFaultSid     = vtd.getCrossDevFaultSid();
    tel.crossDeviceNicBufIntact = vtd.isCrossDevNicBufIntact() ? 1u : 0u;
    tel.nvmePrivateIova         = micant::abi::MICA_VTD143_NVME_IOVA;
    tel.nvmeBackingPhys         = vtd.getNvmeBackingPhys();
    tel.nicPrivateIova          = micant::abi::MICA_VTD143_NIC_IOVA;
    tel.nicBackingPhys          = vtd.getNicBackingPhys();
    tel.crossDeviceFaultAddr    = vtd.getCrossDevFaultAddr();

    tel.amlVmExecuted           = amlVm.isExecuted() ? 1u : 0u;
    tel.amlDsdtLength           = amlVm.getDsdtLength();
    tel.amlMethodsIndexed       = amlVm.getMethodsIndexed();
    tel.amlMethodsEvaluated     = amlVm.getMethodsEvaluated();
    tel.amlOpcodesExecuted      = amlVm.getOpcodesExecuted();
    tel.amlStaEvaluatedOk       = amlVm.getStaEvaluatedOk();
    tel.amlCrsEvaluatedOk       = amlVm.getCrsEvaluatedOk();
    tel.amlS5PackageVal         = amlVm.getS5PackageVal();
    tel.amlExprSelfTestVal      = amlVm.getExprSelfTestVal();

    tel.apQueryCalls            = __atomic_load_n(&s_apHal143Calls, __ATOMIC_ACQUIRE);
    tel.wdk776Calls             = sysLdr.getWdk776Calls();
}

void HalpFillUefiHotPath144Telemetry(
    micant::abi::MicaUefiHotPath144Telemetry& tel,
    bool isAp
) noexcept {
    static volatile uint32_t s_apUefi144Calls = 0u;
    if (isAp) __atomic_add_fetch(&s_apUefi144Calls, 1u, __ATOMIC_RELAXED);

    std::memset(&tel, 0, sizeof(tel));
    tel.magic          = micant::abi::MICA_M144_UEFIHP_MAGIC;
    tel.version        = micant::abi::MICA_M144_UEFIHP_VERSION;
    tel.wdkExportCount = 784u;

    const auto& u128   = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get();
    const auto& hiber  = micant::km::hiber_baremetal::BareMetalHiberEngine::get();
    const auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();

    tel.handoverValid = u128.isHandover144Valid() ? 1u : 0u;
    if (u128.isHandover144Valid()) {
        const auto& h = u128.getHandover144();
        tel.bootEpoch              = h.bootEpoch;
        tel.nvramEpochWriteOk      = h.nvramEpochWriteOk;
        tel.nvramCookieFound       = h.nvramCookieFound;
        tel.bcdNextEntryFound      = h.bcdNextEntryFound;
        tel.bcdNextEntryValue      = h.bcdNextEntryValue;
        tel.bootNextObserved       = h.bootNextObserved;
        tel.s4NtfsPartitionFound   = h.s4NtfsPartitionFound;
        tel.s4BootColdResumed      = h.s4ColdResumed;
        tel.s4BootWakeWritten      = h.s4WakeWritten;
        tel.s4BootHeaderCrc32      = h.s4HeaderCrc32;
        tel.nvramCookieVal         = h.nvramCookieVal;
        tel.s4BootDiskLba          = h.s4DiskLba;
        tel.s4BootPayloadShaPrefix = h.s4PayloadShaPrefix;
    }

    tel.s4KernelWakeObserved  = hiber.isColdWakeObserved() ? 1u : 0u;
    tel.s4KernelRstrCompleted = hiber.isColdRstrCompleted() ? 1u : 0u;
    tel.s4KernelCleanedUp     = hiber.isColdCleanedUp() ? 1u : 0u;
    tel.s4KernelCrcMatched    = hiber.isColdCrcMatched() ? 1u : 0u;
    tel.s4KernelShaMatched    = hiber.isColdShaMatched() ? 1u : 0u;
    tel.s4KernelLastSig       = hiber.getColdLastSig();

    tel.apQueryCalls          = __atomic_load_n(&s_apUefi144Calls, __ATOMIC_ACQUIRE);
    tel.wdk784Calls           = sysLdr.getWdk784Calls();
}

KernelTuSingletonAddrs ExProbeTuSingletons74() noexcept {
    return HalpCaptureLocalSingletons74();
}

} // namespace micant::kernel
